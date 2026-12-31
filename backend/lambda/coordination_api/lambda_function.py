"""coordination_api/lambda_function.py

Coordination-mode API for DVP-FTR-023.

Routes (API Gateway HTTP API):
    POST    /api/v1/coordination/requests
    GET     /api/v1/coordination/requests/{requestId}
    POST    /api/v1/coordination/requests/{requestId}/dispatch
    POST    /api/v1/coordination/requests/{requestId}/callback
    GET     /api/v1/coordination/capabilities
    GET     /api/v1/coordination/context/compact
    OPTIONS /api/v1/coordination/*

Primary responsibilities:
- Persist request state machine with deterministic transitions.
- Decompose outcomes into tracker artifacts before dispatch.
- Dispatch execution (host-v2 via SSM for host-backed modes, direct API for managed-session modes).
- Provide deterministic completion read path (poll request status).
- Support optional callback updates with per-request callback token.
"""

from __future__ import annotations

import datetime as dt
import asyncio
import dataclasses
import gzip
import hashlib
import hmac
import importlib.util
import json
import logging
import os
import pathlib
import re
import sys
import shlex
import ssl
import time
import uuid
import urllib.error
import base64
import urllib.parse
import urllib.request
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

import boto3
from boto3.dynamodb.types import TypeDeserializer, TypeSerializer
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from enceladus_shared.appconfig_flags import flag as _appconfig_flag

try:  # DVP-TSK-A17 (E4-R14): hub token exchange lives in the shared layer; absent -> fail closed
    from enceladus_shared import hub_exchange as _hub_exchange
except Exception:  # noqa: BLE001
    _hub_exchange = None  # type: ignore[assignment]

try:  # DVP-TSK-A23 (E4-R29): web push primitives; absent -> notification routes 503, sender no-ops
    import webpush as _webpush
except Exception:  # noqa: BLE001
    _webpush = None  # type: ignore[assignment]
import cookie_write_guard  # ENC-TSK-U15: the cookie-authenticated write rule (pure, no imports)
import notify_v2  # ENC-TSK-Q83: notify v2 routes + sender (no import of this module)
import component_ownership_api as _ownership_api
import component_ownership_store as _ownership_store

import pings  # ENC-FTR-154 / ENC-TSK-T48: governed ping rows, checker and sender
# ENC-TSK-S94 (ENC-ISS-908): the one sequencing rule for this lambda's status writes.
from version_seq_ops import (
    closed_at_set_parts,
    closed_count_add_parts,
    sequenced_write_parts,
)

try:
    from mcp_client import CoordinationMcpClient
except ModuleNotFoundError:
    _MCP_MODULE_PATH = pathlib.Path(__file__).with_name("mcp_client.py")
    _MCP_SPEC = importlib.util.spec_from_file_location("coordination_mcp_client", _MCP_MODULE_PATH)
    if _MCP_SPEC is None or _MCP_SPEC.loader is None:
        raise
    _MCP_MODULE = importlib.util.module_from_spec(_MCP_SPEC)
    _MCP_SPEC.loader.exec_module(_MCP_MODULE)
    CoordinationMcpClient = _MCP_MODULE.CoordinationMcpClient

# ENC-FTR-084 Phase 1 / ENC-TSK-I93: session-init intent classifier + drift.
try:
    import intent_classifier as _intent_classifier
    import intent_drift as _intent_drift
except ModuleNotFoundError:  # pragma: no cover - packaging fallback
    _IC_PATH = pathlib.Path(__file__).with_name("intent_classifier.py")
    _IC_SPEC = importlib.util.spec_from_file_location("intent_classifier", _IC_PATH)
    _intent_classifier = importlib.util.module_from_spec(_IC_SPEC)  # type: ignore[arg-type]
    _IC_SPEC.loader.exec_module(_intent_classifier)  # type: ignore[union-attr]
    _ID_PATH = pathlib.Path(__file__).with_name("intent_drift.py")
    _ID_SPEC = importlib.util.spec_from_file_location("intent_drift", _ID_PATH)
    _intent_drift = importlib.util.module_from_spec(_ID_SPEC)  # type: ignore[arg-type]
    _ID_SPEC.loader.exec_module(_intent_drift)  # type: ignore[union-attr]

# ENC-FTR-084 Ph2 / ENC-TSK-K02: intent-classifier training loop (scheduled).
try:
    import intent_training as _intent_training
except ModuleNotFoundError:  # pragma: no cover - packaging fallback
    _IT_PATH = pathlib.Path(__file__).with_name("intent_training.py")
    _IT_SPEC = importlib.util.spec_from_file_location("intent_training", _IT_PATH)
    _intent_training = importlib.util.module_from_spec(_IT_SPEC)  # type: ignore[arg-type]
    _IT_SPEC.loader.exec_module(_intent_training)  # type: ignore[union-attr]

# ENC-TSK-J04 / ENC-FTR-074 Ph3: agent-credential lifecycle allocator. Import with the
# same packaging fallback used above so a flat-zip deploy resolves it by file path.
try:
    import agent_id_alloc as _agent_id_alloc
except ModuleNotFoundError:  # pragma: no cover - packaging fallback
    _AIA_PATH = pathlib.Path(__file__).with_name("agent_id_alloc.py")
    _AIA_SPEC = importlib.util.spec_from_file_location("agent_id_alloc", _AIA_PATH)
    _agent_id_alloc = importlib.util.module_from_spec(_AIA_SPEC)  # type: ignore[arg-type]
    _AIA_SPEC.loader.exec_module(_agent_id_alloc)  # type: ignore[union-attr]

# ENC-TSK-L11 / B64 Ph3: provider adapter interface + registry.
try:
    from provider_adapters import (
        dispatch_via_provider_adapter,
        wire_default_provider_adapters,
    )
except ModuleNotFoundError:  # pragma: no cover - packaging fallback
    _PA_PATH = pathlib.Path(__file__).with_name("provider_adapters")
    _PA_INIT = _PA_PATH / "__init__.py"
    _PA_SPEC = importlib.util.spec_from_file_location("provider_adapters", _PA_INIT)
    _PA_MODULE = importlib.util.module_from_spec(_PA_SPEC)  # type: ignore[arg-type]
    _PA_SPEC.loader.exec_module(_PA_MODULE)  # type: ignore[union-attr]
    dispatch_via_provider_adapter = _PA_MODULE.dispatch_via_provider_adapter
    wire_default_provider_adapters = _PA_MODULE.wire_default_provider_adapters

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

try:
    import certifi

    _CERT_BUNDLE = certifi.where()
except Exception:
    _CERT_BUNDLE = None

# Budget Hierarchy Controller (ENC-FTR-083 Ph1 / ENC-TSK-I86; Ph2 / ENC-TSK-I87).
# Imported with the same defensive fallback as mcp_client so a flat-file Lambda
# package and a package-relative import both resolve.
try:
    from budget_hierarchy import log_session_budget_allocation, evaluate_corpus_budget
except ModuleNotFoundError:
    _BHC_MODULE_PATH = pathlib.Path(__file__).with_name("budget_hierarchy.py")
    _BHC_SPEC = importlib.util.spec_from_file_location("coordination_budget_hierarchy", _BHC_MODULE_PATH)
    if _BHC_SPEC is None or _BHC_SPEC.loader is None:
        raise
    _BHC_MODULE = importlib.util.module_from_spec(_BHC_SPEC)
    _BHC_SPEC.loader.exec_module(_BHC_MODULE)
    log_session_budget_allocation = _BHC_MODULE.log_session_budget_allocation
    evaluate_corpus_budget = _BHC_MODULE.evaluate_corpus_budget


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


def _first_nonempty_env(*names: str) -> str:
    for name in names:
        value = str(os.environ.get(name, "")).strip()
        if value:
            return value
    return ""


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

COORDINATION_TABLE = os.environ.get("COORDINATION_TABLE", "coordination-requests")
TRACKER_TABLE = os.environ.get("TRACKER_TABLE", "devops-project-tracker")
PROJECTS_TABLE = os.environ.get("PROJECTS_TABLE", "projects")
# ENC-TSK-M27 deploy-nudge (2026-07-08): the queue-read surfaces below merged in
# #958 but the gamma affected-set detector (tools/compute_affected_targets.py
# resolve_last_deployed_sha) raced a concurrent CFN stack deploy that posted its
# own success Deployment record for the same commit, so base_sha==head_sha and
# the Lambda deploy step skipped this function (0 functions deployed). This
# comment-only touch gives the affected-set diff a real change to catch so the
# already-merged code actually ships. See flagged follow-up: fix the detector's
# base_sha resolution to not trust deployment records from sibling CFN-only
# workflows for the same environment name. (Re-push to refresh PR Commit Gate
# payload after a body-only edit added the CCI token.)
# ENC-TSK-M27: io-queue read surfaces. GITHUB_* envs are the existing ENC-FTR-021
# GitHub App credential path (already provisioned on this function -- see
# infrastructure/cloudformation/02-compute.yaml CoordinationApiFunction -- and
# mirrored from backend/lambda/deploy_decide/lambda_function.py). No new secret.
GITHUB_APP_ID = os.environ.get("GITHUB_APP_ID", "")
GITHUB_INSTALLATION_ID = os.environ.get("GITHUB_INSTALLATION_ID", "")
GITHUB_PRIVATE_KEY_SECRET = os.environ.get("GITHUB_PRIVATE_KEY_SECRET", "devops/github-app/private-key")
GITHUB_QUEUE_REPO = os.environ.get("GITHUB_QUEUE_REPO", "NX-2021-L/enceladus")
# Same default/threshold convention as backend/lambda/stale_checkout_monitor/lambda_function.py
# (DOC-476D273C6566) so the PWA queue and the scheduled monitor agree on "stale".
STALE_CHECKOUT_THRESHOLD_MINUTES = int(
    os.environ.get("STALE_CHECKOUT_THRESHOLD_MINUTES", "") or 240
)
COMPONENTS_TABLE = os.environ.get("COMPONENTS_TABLE", "component-registry")
DOCUMENTS_TABLE = os.environ.get("DOCUMENTS_TABLE", "documents")
GOVERNANCE_POLICIES_TABLE = os.environ.get("GOVERNANCE_POLICIES_TABLE", "governance-policies")
# ENC-TSK-I27 / ENC-FTR-116: canonical governance-version record written by devops-recompute-governance.
GOVERNANCE_VERSION_TABLE = os.environ.get("GOVERNANCE_VERSION_TABLE", "governance-version")
GOVERNANCE_VERSION_RECORD_ID = "governance-version-current"
AUTH_TOKENS_TABLE = os.environ.get("AUTH_TOKENS_TABLE", GOVERNANCE_POLICIES_TABLE)
DYNAMODB_REGION = os.environ.get("DYNAMODB_REGION", "us-west-2")
SSM_REGION = os.environ.get("SSM_REGION", "us-west-2")
CORS_ORIGIN = os.environ.get("CORS_ORIGIN", "https://enceladus.jreese.net")
GOVERNANCE_PROJECT_ID = os.environ.get("GOVERNANCE_PROJECT_ID", "devops")
GOVERNANCE_KEYWORD = os.environ.get("GOVERNANCE_KEYWORD", "governance-file")
# ENC-TSK-729: push-on-write sync — Lambda name for async document store refresh
DOCUMENT_API_LAMBDA_NAME = os.environ.get("DOCUMENT_API_LAMBDA_NAME", "devops-document-api")
# ENC-TSK-Q26: push-on-write bundle-root recompute (ENC-ISS-799). Empty value disables the
# nudge and leaves the hourly devops-recompute-governance-backstop rule as the only trigger.
RECOMPUTE_GOVERNANCE_LAMBDA_NAME = os.environ.get(
    "RECOMPUTE_GOVERNANCE_LAMBDA_NAME", "devops-recompute-governance"
)
# ENC-FTR-121 Ph3 (ENC-TSK-J70): tracker_mutation Lambda hosting applyEscalatedMutation.
# Default derives the environment suffix so a code deploy that races the CFN env
# addition still targets the same environment's tracker mutation function.
TRACKER_MUTATION_LAMBDA_NAME = os.environ.get(
    "TRACKER_MUTATION_LAMBDA_NAME",
    f"devops-tracker-mutation-api{os.environ.get('ENVIRONMENT_SUFFIX', '')}",
)
# ADE Component C: shared secret used to verify Cursor Cloud Agents completion
# webhook signatures (HMAC-SHA256 over the raw body). Sourced via SSM/Secrets
# param in CFN (see infrastructure/cloudformation/02-compute.yaml). Empty default
# means signature verification fails closed.
CURSOR_WEBHOOK_SECRET = os.environ.get("CURSOR_WEBHOOK_SECRET", "")
S3_BUCKET = os.environ.get("S3_BUCKET", "jreese-net")
S3_GOVERNANCE_PREFIX = os.environ.get("S3_GOVERNANCE_PREFIX", "governance/live")
S3_GOVERNANCE_HISTORY_PREFIX = os.environ.get("S3_GOVERNANCE_HISTORY_PREFIX", "governance/history")
COORDINATION_SESSION_ARCHIVE_BUCKET = os.environ.get("COORDINATION_SESSION_ARCHIVE_BUCKET", S3_BUCKET)
COORDINATION_SESSION_ARCHIVE_PREFIX = os.environ.get("COORDINATION_SESSION_ARCHIVE_PREFIX", "codex-sessions")
COORDINATION_SESSION_ARCHIVE_ENABLED = (
    os.environ.get("COORDINATION_SESSION_ARCHIVE_ENABLED", "true").strip().lower() == "true"
)
COORDINATION_SESSION_ARCHIVE_SCHEMA_VERSION = os.environ.get(
    "COORDINATION_SESSION_ARCHIVE_SCHEMA_VERSION",
    "2026-02-28.v1",
)
COORDINATION_SESSION_ARCHIVE_RETRY_ATTEMPTS = max(
    1,
    int(os.environ.get("COORDINATION_SESSION_ARCHIVE_RETRY_ATTEMPTS", "3")),
)
COORDINATION_SESSION_ARCHIVE_BUFFER_DIR = os.environ.get(
    "COORDINATION_SESSION_ARCHIVE_BUFFER_DIR",
    "/tmp/coordination-session-archive-buffer",
)
COORDINATION_AGENT_MEMORY_PREFIX = os.environ.get(
    "COORDINATION_AGENT_MEMORY_PREFIX",
    "coordination-agent-memory",
)
CLAUDE_MEMORY_TOOL_LOOP_MAX_ITERATIONS = max(
    1,
    int(os.environ.get("CLAUDE_MEMORY_TOOL_LOOP_MAX_ITERATIONS", "8")),
)
AUTH_TOKEN_POLICY_PREFIX = "service_token#"
OAUTH_CLIENT_POLICY_PREFIX = "oauth_client#"
AUTH_ALLOWED_PERMISSIONS = {"read", "write", "put", "delete", "admin"}

COGNITO_USER_POOL_ID = os.environ.get("COGNITO_USER_POOL_ID", "")
COGNITO_CLIENT_ID = os.environ.get("COGNITO_CLIENT_ID", "")
COGNITO_REGION = os.environ.get("COGNITO_REGION", "")
TERMINAL_COGNITO_SECRET_ID = os.environ.get(
    "TERMINAL_COGNITO_SECRET_ID",
    "devops/coordination/cognito/terminal-agent",
)
TERMINAL_COGNITO_AUTH_FLOW = os.environ.get(
    "TERMINAL_COGNITO_AUTH_FLOW",
    "USER_PASSWORD_AUTH",
).strip() or "USER_PASSWORD_AUTH"
TERMINAL_COGNITO_DEFAULT_ORIGIN = os.environ.get(
    "TERMINAL_COGNITO_DEFAULT_ORIGIN",
    CORS_ORIGIN,
).strip() or CORS_ORIGIN
TERMINAL_COGNITO_REFRESH_MAX_AGE_SECONDS = int(
    os.environ.get("TERMINAL_COGNITO_REFRESH_MAX_AGE_SECONDS", "2592000")
)
# ENC-ISS-559: cookie names in the terminal-session bundle that carry raw
# Cognito token material. When include_tokens=false these must be redacted
# from cookies / playwright_cookies / set_cookie_headers, not just withheld
# from the separate "tokens" object.
_COGNITO_TOKEN_COOKIE_NAMES = frozenset({"enceladus_id_token", "enceladus_refresh_token"})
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

HOST_V2_INSTANCE_ID = os.environ.get("HOST_V2_INSTANCE_ID", "i-0523f94e99ec15a1e")
HOST_V2_WORK_ROOT = os.environ.get("HOST_V2_WORK_ROOT", "/home/ec2-user/claude-code-dev")
HOST_V2_PROJECT = os.environ.get("HOST_V2_PROJECT", "devops")
HOST_V2_AWS_PROFILE = os.environ.get("HOST_V2_AWS_PROFILE", "ec2-role")
HOST_V2_TIMEOUT_SECONDS = int(
    os.environ.get("HOST_V2_TIMEOUT_SECONDS", os.environ.get("DISPATCH_TIMEOUT_SECONDS", "1800"))
)
DISPATCH_TIMEOUT_CEILING_SECONDS = int(os.environ.get("DISPATCH_TIMEOUT_CEILING_SECONDS", "1800"))
SSM_DOCUMENT_NAME = os.environ.get("SSM_DOCUMENT_NAME", "AWS-RunShellScript")
HOST_V2_ENCELADUS_MCP_INSTALLER = os.environ.get(
    "HOST_V2_ENCELADUS_MCP_INSTALLER",
    "tools/enceladus-mcp-server/install_profile.sh",
)
HOST_V2_PROVIDER_CHECK_SCRIPT = os.environ.get(
    "HOST_V2_PROVIDER_CHECK_SCRIPT",
    "projects/devops/tools/agentcli-host-v2/provider_rotation_check.py",
)
HOST_V2_MCP_PROFILE_PATH = os.environ.get("HOST_V2_MCP_PROFILE_PATH", ".claude/mcp.json")
HOST_V2_MCP_MARKER_PATH = os.environ.get(
    "HOST_V2_MCP_MARKER_PATH",
    ".cache/enceladus/mcp-profile-installed-v1.json",
)
HOST_V2_MCP_BOOTSTRAP_RETRY_BACKOFF_SECONDS = tuple(
    int(part.strip())
    for part in os.environ.get("HOST_V2_MCP_BOOTSTRAP_RETRY_BACKOFF_SECONDS", "2,5,10").split(",")
    if part.strip()
)
if not HOST_V2_MCP_BOOTSTRAP_RETRY_BACKOFF_SECONDS:
    HOST_V2_MCP_BOOTSTRAP_RETRY_BACKOFF_SECONDS = (2, 5, 10)
HOST_V2_MCP_BOOTSTRAP_MAX_ATTEMPTS = int(
    os.environ.get(
        "HOST_V2_MCP_BOOTSTRAP_MAX_ATTEMPTS",
        str(len(HOST_V2_MCP_BOOTSTRAP_RETRY_BACKOFF_SECONDS) + 1),
    )
)
HOST_V2_MCP_BOOTSTRAP_SCRIPT = os.environ.get(
    "HOST_V2_MCP_BOOTSTRAP_SCRIPT",
    "tools/enceladus-mcp-server/host_v2_first_bootstrap.sh",
)
HOST_V2_FLEET_LAUNCH_TEMPLATE_ID = os.environ.get("HOST_V2_FLEET_LAUNCH_TEMPLATE_ID", "")
HOST_V2_FLEET_LAUNCH_TEMPLATE_VERSION = os.environ.get("HOST_V2_FLEET_LAUNCH_TEMPLATE_VERSION", "$Default")
HOST_V2_FLEET_USER_DATA_TEMPLATE = os.environ.get(
    "HOST_V2_FLEET_USER_DATA_TEMPLATE",
    "tools/enceladus-mcp-server/host_v2_user_data_template.sh",
)
HOST_V2_FLEET_ENABLED = os.environ.get("HOST_V2_FLEET_ENABLED", "true").lower() == "true"
HOST_V2_FLEET_FALLBACK_TO_STATIC = os.environ.get("HOST_V2_FLEET_FALLBACK_TO_STATIC", "true").lower() == "true"
HOST_V2_FLEET_MAX_ACTIVE_DISPATCHES = int(os.environ.get("HOST_V2_FLEET_MAX_ACTIVE_DISPATCHES", "3"))
HOST_V2_FLEET_READINESS_TIMEOUT_SECONDS = int(os.environ.get("HOST_V2_FLEET_READINESS_TIMEOUT_SECONDS", "420"))
HOST_V2_FLEET_READINESS_POLL_SECONDS = int(os.environ.get("HOST_V2_FLEET_READINESS_POLL_SECONDS", "15"))
HOST_V2_FLEET_INSTANCE_TTL_SECONDS = int(os.environ.get("HOST_V2_FLEET_INSTANCE_TTL_SECONDS", "3600"))
HOST_V2_FLEET_SWEEP_ON_DISPATCH = os.environ.get("HOST_V2_FLEET_SWEEP_ON_DISPATCH", "true").lower() == "true"
HOST_V2_FLEET_SWEEP_GRACE_SECONDS = int(os.environ.get("HOST_V2_FLEET_SWEEP_GRACE_SECONDS", "300"))
HOST_V2_FLEET_AUTO_TERMINATE_ON_TERMINAL = (
    os.environ.get("HOST_V2_FLEET_AUTO_TERMINATE_ON_TERMINAL", "true").lower() == "true"
)
HOST_V2_FLEET_TAG_MANAGED_BY_VALUE = os.environ.get(
    "HOST_V2_FLEET_TAG_MANAGED_BY_VALUE",
    "enceladus-coordination",
)
HOST_V2_FLEET_NAME_PREFIX = os.environ.get("HOST_V2_FLEET_NAME_PREFIX", "enceladus-host-v2-fleet")
DEFAULT_OPENAI_CODEX_MODEL = os.environ.get("DEFAULT_OPENAI_CODEX_MODEL", "gpt-5.1-codex-max")
OPENAI_API_BASE_URL = os.environ.get("OPENAI_API_BASE_URL", "https://api.openai.com")
OPENAI_API_TIMEOUT_SECONDS = float(os.environ.get("OPENAI_API_TIMEOUT_SECONDS", "45"))
OPENAI_API_ORGANIZATION = os.environ.get("OPENAI_API_ORGANIZATION", "")
OPENAI_API_PROJECT = os.environ.get("OPENAI_API_PROJECT", "")
OPENAI_MAX_OUTPUT_TOKENS_MIN = int(os.environ.get("OPENAI_MAX_OUTPUT_TOKENS_MIN", "64"))
OPENAI_MAX_OUTPUT_TOKENS_MAX = int(os.environ.get("OPENAI_MAX_OUTPUT_TOKENS_MAX", "16384"))
DEFAULT_CLAUDE_AGENT_MODEL = os.environ.get("DEFAULT_CLAUDE_AGENT_MODEL", "claude-sonnet-4-6")
ANTHROPIC_API_BASE_URL = os.environ.get("ANTHROPIC_API_BASE_URL", "https://api.anthropic.com")
ANTHROPIC_API_VERSION = os.environ.get("ANTHROPIC_API_VERSION", "2023-06-01")
ANTHROPIC_API_TIMEOUT_SECONDS = float(os.environ.get("ANTHROPIC_API_TIMEOUT_SECONDS", "120"))
ANTHROPIC_API_STREAM_TIMEOUT_SECONDS = float(os.environ.get("ANTHROPIC_API_STREAM_TIMEOUT_SECONDS", "300"))
CLAUDE_API_MAX_TOKENS_DEFAULT = int(os.environ.get("CLAUDE_API_MAX_TOKENS_DEFAULT", "4096"))
CLAUDE_API_MAX_TOKENS_MIN = int(os.environ.get("CLAUDE_API_MAX_TOKENS_MIN", "64"))
CLAUDE_API_MAX_TOKENS_MAX = int(os.environ.get("CLAUDE_API_MAX_TOKENS_MAX", "128000"))
CLAUDE_THINKING_BUDGET_DEFAULT = int(os.environ.get("CLAUDE_THINKING_BUDGET_DEFAULT", "8192"))
CLAUDE_THINKING_BUDGET_MIN = int(os.environ.get("CLAUDE_THINKING_BUDGET_MIN", "1024"))
CLAUDE_THINKING_BUDGET_MAX = int(os.environ.get("CLAUDE_THINKING_BUDGET_MAX", "65536"))
CLAUDE_PROMPT_CACHE_TTL = os.environ.get("CLAUDE_PROMPT_CACHE_TTL", "1h")
SECRETS_REGION = os.environ.get("SECRETS_REGION", "us-west-2")
OPENAI_API_KEY_SECRET_ID = os.environ.get(
    "OPENAI_API_KEY_SECRET_ID",
    "devops/coordination/openai/api-key",
)
ANTHROPIC_API_KEY_SECRET_ID = os.environ.get(
    "ANTHROPIC_API_KEY_SECRET_ID",
    "devops/coordination/anthropic/api-key",
)
BEDROCK_AGENT_RUNTIME_REGION = os.environ.get("BEDROCK_AGENT_RUNTIME_REGION", "us-east-1")
BEDROCK_AGENT_ID = os.environ.get("BEDROCK_AGENT_ID", "")
BEDROCK_AGENT_ALIAS_ID = os.environ.get("BEDROCK_AGENT_ALIAS_ID", "")
BEDROCK_AGENT_ENABLE_TRACE = os.environ.get("BEDROCK_AGENT_ENABLE_TRACE", "false").lower() == "true"
BEDROCK_AGENT_INSTRUCTIONS_URI = "governance://agents/bedrock-agent-instructions.md"
ROTATION_WARNING_DAYS = int(os.environ.get("ROTATION_WARNING_DAYS", "14"))

MAX_OUTCOMES = int(os.environ.get("MAX_OUTCOMES", "25"))
MAX_OUTCOME_LENGTH = int(os.environ.get("MAX_OUTCOME_LENGTH", "500"))
MAX_TITLE_LENGTH = int(os.environ.get("MAX_TITLE_LENGTH", "240"))
MAX_CONSTRAINT_SIZE = int(os.environ.get("MAX_CONSTRAINT_SIZE", "5000"))
IDEMPOTENCY_WINDOW_SECONDS = int(os.environ.get("IDEMPOTENCY_WINDOW_SECONDS", "86400"))
CALLBACK_TOKEN_TTL_SECONDS = int(os.environ.get("CALLBACK_TOKEN_TTL_SECONDS", "7200"))
MAX_DISPATCH_ATTEMPTS = int(os.environ.get("MAX_DISPATCH_ATTEMPTS", "3"))
DEBOUNCE_WINDOW_SECONDS = int(os.environ.get("DEBOUNCE_WINDOW_SECONDS", "180"))  # 3 min per v0.3 contract §6.1.1
DISPATCH_LOCK_BUFFER_SECONDS = int(os.environ.get("DISPATCH_LOCK_BUFFER_SECONDS", "60"))
DEAD_LETTER_TIMEOUT_MULTIPLIER = int(os.environ.get("DEAD_LETTER_TIMEOUT_MULTIPLIER", "2"))
DEAD_LETTER_SNS_TOPIC_ARN = os.environ.get("DEAD_LETTER_SNS_TOPIC_ARN", "")

COORDINATION_GSI_PROJECT = os.environ.get("COORDINATION_GSI_PROJECT", "project-updated-index")
COORDINATION_GSI_IDEMPOTENCY = os.environ.get("COORDINATION_GSI_IDEMPOTENCY", "idempotency-key-index")
TRACKER_GSI_PROJECT_TYPE = os.environ.get("TRACKER_GSI_PROJECT_TYPE", "project-type-index")
ENCELADUS_MCP_SERVER_PATH = os.environ.get(
    "ENCELADUS_MCP_SERVER_PATH",
    "tools/enceladus-mcp-server/server.py",
)

ENABLE_CLAUDE_HEADLESS = _appconfig_flag("enable_claude_headless", env_fallback="ENABLE_CLAUDE_HEADLESS")

# v0.3 callback infrastructure
CALLBACK_EVENTBRIDGE_BUS = os.environ.get("CALLBACK_EVENTBRIDGE_BUS", "default")
CALLBACK_SQS_QUEUE_URL = os.environ.get("CALLBACK_SQS_QUEUE_URL", "")
CALLBACK_EVENT_SOURCE = os.environ.get("CALLBACK_EVENT_SOURCE", "enceladus.coordination")
CALLBACK_EVENT_DETAIL_TYPE = os.environ.get("CALLBACK_EVENT_DETAIL_TYPE", "coordination.callback")
FEED_SUBSCRIPTIONS_TABLE = os.environ.get("FEED_SUBSCRIPTIONS_TABLE", "feed-subscriptions")
# ENC-TSK-I71 (ENC-FTR-117 AC#8), backported to v4 by ENC-TSK-J91: master enable flag for
# the scheduled agent-session idle-sweep. Threshold default lives in config.py and is the
# default of agent_id_alloc.sweep_idle_sessions; only the enable flag is read here.
AGENT_SESSIONS_IDLE_SWEEP_ENABLED = (
    os.environ.get("AGENT_SESSIONS_IDLE_SWEEP_ENABLED", "true").lower() == "true"
)
# ENC-ISS-441 / ENC-TSK-J94: master enable flag for the 10-minute unclaim TTL sweep
# (ghost-registration reaper). TTL default lives in config.py and is the default of
# agent_id_alloc.sweep_unclaimed_sessions; only the enable flag is read here.
AGENT_SESSIONS_UNCLAIM_SWEEP_ENABLED = (
    os.environ.get("AGENT_SESSIONS_UNCLAIM_SWEEP_ENABLED", "true").lower() == "true"
)
# ENC-FTR-084 Phase 1 / ENC-TSK-I93: session-init intent classifier config.
GRAPH_QUERY_API_URL = os.environ.get("GRAPH_QUERY_API_URL", "").strip()
DRIFT_TELEMETRY_TABLE = os.environ.get("DRIFT_TELEMETRY_TABLE", "").strip()
FEED_PUSH_DEFAULT_EVENT_BUS = os.environ.get("FEED_PUSH_DEFAULT_EVENT_BUS", "default")
FEED_PUSH_HTTP_TIMEOUT_SECONDS = float(os.environ.get("FEED_PUSH_HTTP_TIMEOUT_SECONDS", "5"))
MCP_CONNECTIVITY_BACKOFF_SECONDS = (10, 30, 60)
DISPATCH_WORKLOG_MAX_ENTRIES = int(os.environ.get("DISPATCH_WORKLOG_MAX_ENTRIES", "100"))
WORKER_RUNTIME_LOG_GROUP = os.environ.get("WORKER_RUNTIME_LOG_GROUP", "/enceladus/coordination/worker-runtime")
MCP_SERVER_LOG_GROUP = os.environ.get("MCP_SERVER_LOG_GROUP", "/enceladus/mcp/server")
MCP_AUDIT_CALLER_IDENTITY = os.environ.get("MCP_AUDIT_CALLER_IDENTITY", "devops-coordination-api")
COORDINATION_PUBLIC_BASE_URL = os.environ.get("COORDINATION_PUBLIC_BASE_URL", "https://enceladus.jreese.net")
COORDINATION_MCP_HTTP_PATH = os.environ.get("COORDINATION_MCP_HTTP_PATH", "/api/v1/coordination/mcp")
ENABLE_MCP_GOVERNANCE_PROMPT = _appconfig_flag("enable_mcp_governance_prompt", env_fallback="ENABLE_MCP_GOVERNANCE_PROMPT", default=True)
# ENC-FTR-052: Governed Lesson Primitive
ENABLE_LESSON_PRIMITIVE = _appconfig_flag("enable_lesson_primitive", env_fallback="ENABLE_LESSON_PRIMITIVE")
# ENC-FTR-076 / ENC-TSK-E08: Agent-proposable component registry.
# Gates POST /api/v1/coordination/components/propose + component.propose MCP action.
# ENC-TSK-S82: resolves true when unset or when AppConfig is unreachable; an explicit false still disables.
ENABLE_COMPONENT_PROPOSAL = _appconfig_flag("enable_component_proposal", env_fallback="ENABLE_COMPONENT_PROPOSAL", default=True)
GOVERNANCE_PROMPT_MAX_CHARS = int(os.environ.get("GOVERNANCE_PROMPT_MAX_CHARS", "120000"))
GOVERNANCE_PROMPT_RESOURCE_URIS_FALLBACK = (
    "governance://agents.md",
    "governance://agents/lifecycle-primer.md",
    "governance://agents/bootstrap-template.md",
    "governance://agents/agents-reference-project-tracking.md",
    "governance://agents/agents-reference-guide-numbering.md",
    "governance://agents/agents-reference-markdown.md",
    "governance://agents/agent-manifest.json",
    "governance://agents/agent-schema.json",
)
_GOVERNANCE_PROMPT_PRIORITY_URIS = (
    "governance://agents.md",
    "governance://agents/lifecycle-primer.md",
    "governance://agents/bootstrap-template.md",
)

_VALID_EXECUTION_MODES = {
    "preflight",
    "codex_full_auto",
    "codex_app_server",
    "claude_headless",
    "claude_agent_sdk",
    "aws_step_function",
    "bedrock_agent",
}

# ---------------------------------------------------------------------------
# Anthropic model routing — maps task_complexity to optimal model
# ---------------------------------------------------------------------------
_CLAUDE_MODEL_ROUTING = {
    "simple": "claude-haiku-4-5-20251001",
    "standard": "claude-sonnet-4-6",
    "complex": "claude-opus-4-6",
    "critical": "claude-opus-4-6",
}
_CLAUDE_VALID_TASK_COMPLEXITIES = {"simple", "standard", "complex", "critical"}

# Pricing per million tokens (USD) for cost attribution
_CLAUDE_PRICING = {
    "claude-haiku-4-5-20251001": {"input": 1.00, "output": 5.00, "cache_write_5m": 1.25, "cache_write_1h": 2.00, "cache_read": 0.10},
    "claude-sonnet-4-6": {"input": 3.00, "output": 15.00, "cache_write_5m": 3.75, "cache_write_1h": 6.00, "cache_read": 0.30},
    "claude-sonnet-4-5-20250929": {"input": 3.00, "output": 15.00, "cache_write_5m": 3.75, "cache_write_1h": 6.00, "cache_read": 0.30},
    "claude-opus-4-6": {"input": 5.00, "output": 25.00, "cache_write_5m": 6.25, "cache_write_1h": 10.00, "cache_read": 0.50},
}
_CLAUDE_DEFAULT_PRICING = {"input": 3.00, "output": 15.00, "cache_write_5m": 3.75, "cache_write_1h": 6.00, "cache_read": 0.30}

# Models that support adaptive thinking (no manual budget_tokens)
_CLAUDE_ADAPTIVE_THINKING_MODELS = {"claude-opus-4-6"}

# Context window limits per model
_CLAUDE_CONTEXT_LIMITS = {
    "claude-haiku-4-5-20251001": 200_000,
    "claude-sonnet-4-6": 200_000,
    "claude-sonnet-4-5-20250929": 200_000,
    "claude-opus-4-6": 200_000,
}
_CLAUDE_DEFAULT_CONTEXT_LIMIT = 200_000

# --- Context-management beta (ENC-TSK-G17 / G60/G61/G62) -------------------
# Anthropic's context-management beta evicts stale tool_use/tool_result blocks
# once an input-token threshold is crossed, so long coordination loops stop
# carrying thousands of tokens of dead context after 20+ tool calls.
CLAUDE_CONTEXT_MANAGEMENT_BETA = "context-management-2025-06-27"
_CLAUDE_CLEAR_TOOL_USES_EDIT_TYPE = "clear_tool_uses_20250919"
_CLAUDE_CLEAR_THINKING_EDIT_TYPE = "clear_thinking_20251015"
# clear_tool_uses config: trigger at 100k input tokens, keep the last 5 tool-use
# records so the agent retains recent working context.
_CLAUDE_CONTEXT_MANAGEMENT_TRIGGER_INPUT_TOKENS = 100_000
_CLAUDE_CONTEXT_MANAGEMENT_KEEP_TOOL_USES = 5
# Client-side memory tool (Anthropic-defined, schema-less) used to persist what
# matters before eviction. The tool itself is excluded from clear_tool_uses so
# the agent never loses its own memory writes/reads.
_CLAUDE_MEMORY_TOOL_TYPE = "memory_20250818"
_CLAUDE_MEMORY_TOOL_NAME = "memory"
# Enceladus memory-file schema: what a coordination agent should preserve across
# eviction. This documents the intended memory-file content shape; the actual
# storage backend is a follow-up (see _dispatch_claude_api docstring / report).
_ENCELADUS_MEMORY_FILE_SCHEMA = {
    "type": "object",
    "description": "Enceladus coordination-loop memory record preserved across "
    "context-management tool-result eviction.",
    "properties": {
        "plan_anchors": {
            "type": "array",
            "description": "Stable ENC-PLN/ENC-TSK/DOC anchors and their intent.",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "string"},
                    "note": {"type": "string"},
                },
                "required": ["id"],
                "additionalProperties": False,
            },
        },
        "active_governance_hash": {
            "type": "string",
            "description": "The governance_hash captured at session init.",
        },
        "active_task_state": {
            "type": "object",
            "description": "Checkout/lifecycle state for the task in flight.",
            "properties": {
                "task_id": {"type": "string"},
                "status": {"type": "string"},
                "transition_type": {"type": "string"},
                "components": {"type": "array", "items": {"type": "string"}},
                "cai": {"type": "string"},
                "cci": {"type": "string"},
                "commit_sha": {"type": "string"},
            },
            "additionalProperties": True,
        },
    },
    "additionalProperties": True,
}
_VALID_TERMINAL_STATES = {"succeeded", "failed", "cancelled", "dead_letter"}
_VALID_PROVIDERS = {"claude_agent_sdk", "openai_codex", "aws_native", "aws_bedrock_agent"}
_CLAUDE_PERMISSION_MODES = {"plan", "acceptEdits", "default"}
_ENCELADUS_INTERFACE_MODES = {"raw", "code"}
_ENCELADUS_DEFAULT_INTERFACE_MODE = "raw"
_ENCELADUS_CODE_MODE_TOOLS = {
    "search",
    "coordination",
    "get_compact_context",
    "execute",
}
_ENCELADUS_ALLOWED_RAW_TOOLS = {
    "projects_list",
    "projects_get",
    "tracker_get",
    "tracker_list",
    "tracker_pending_updates",
    "tracker_validation_rules",
    "tracker_creation_rules",
    "tracker_set",
    "tracker_log",
    "tracker_create",
    "documents_search",
    "documents_get",
    "documents_list",
    "check_document_policy",
    "documents_put",
    "documents_patch",
    "reference_search",
    "get_code_map",
    "get_issue_context",
    "get_architecture_excerpts",
    "deploy_state_get",
    "deploy_history",
    "deploy_history_list",
    "deploy_submit",
    "deploy_state_set",
    "deploy_status",
    "deploy_status_get",
    "deploy_trigger",
    "deploy_pending_requests",
    "changelog_history",
    "changelog_history_all",
    "changelog_version",
    "coordination_capabilities",
    "coordination_request_get",
    "coordination_cognito_session",
    "governance_hash",
    "governance_get",
    "governance_dictionary",
    "connection_health",
    "dispatch_plan_generate",
    "dispatch_plan_dry_run",
    "github_projects_list",
}
_ENCELADUS_ALLOWED_TOOLS = _ENCELADUS_ALLOWED_RAW_TOOLS | _ENCELADUS_CODE_MODE_TOOLS
_RETRY_BACKOFF_SECONDS = (10, 60, 300)
_RETRIABLE_FAILURE_CLASSES = {"network_timeout", "provider_transient", "host_unavailable"}
_NON_RETRIABLE_FAILURE_CLASSES = {"auth_invalid", "governance_stale", "input_validation"}

_STATE_INTAKE_RECEIVED = "intake_received"
_STATE_QUEUED = "queued"
_STATE_DISPATCHING = "dispatching"
_STATE_RUNNING = "running"
_STATE_DEAD_LETTER = "dead_letter"

_TRANSITIONS = {
    "intake_received": {"queued", "cancelled"},
    "queued": {"dispatching", "failed", "cancelled"},
    "dispatching": {"running", "queued", "failed", "cancelled", "dead_letter"},
    "running": {"succeeded", "failed", "cancelled", "dead_letter"},
    "succeeded": set(),
    "failed": {"dispatching", "cancelled", "dead_letter"},
    "cancelled": set(),
    "dead_letter": set(),
}

_TYPE_TO_SEGMENT = {
    "task": "TSK",
    "issue": "ISS",
    "feature": "FTR",
    "lesson": "LSN",
    "plan": "PLN",
}

_SEGMENT_TO_TYPE = {v: k for k, v in _TYPE_TO_SEGMENT.items()}

_DEFAULT_STATUS = {
    "task": "open",
    "issue": "open",
    "feature": "planned",
    "plan": "drafted",
    "lesson": "draft",
}


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logger = logging.getLogger()
logger.setLevel(logging.INFO)


class _ModuleHost:
    """This module as the ownership code's host: its own globals, looked up late, so
    that a patched helper is seen even when the module is loaded twice (tests)."""

    def __getattr__(self, name: str):
        try:
            return globals()[name]
        except KeyError:
            raise AttributeError(name) from None


_HOST = _ModuleHost()


# ---------------------------------------------------------------------------
# Serialization helpers
# ---------------------------------------------------------------------------

_deserializer = TypeDeserializer()
_serializer = TypeSerializer()


def _serialize(value: Any) -> Dict[str, Any]:
    return _serializer.serialize(value)


def _deserialize(raw: Dict[str, Any]) -> Dict[str, Any]:
    return {k: _deserializer.deserialize(v) for k, v in raw.items()}


def _now_z() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _unix_now() -> int:
    return int(time.time())


def _fetch_log_stream_token(log_group: str, stream_name: str) -> Optional[str]:
    try:
        resp = _get_logs().describe_log_streams(
            logGroupName=log_group,
            logStreamNamePrefix=stream_name,
            limit=1,
        )
    except Exception:
        return None
    streams = resp.get("logStreams") or []
    if not streams:
        return None
    return streams[0].get("uploadSequenceToken")


def _emit_cloudwatch_json(log_group: str, payload: Dict[str, Any], stream_name: str = "coordination-audit") -> None:
    if not log_group:
        return
    logs = _get_logs()
    key = (log_group, stream_name)

    try:
        logs.create_log_group(logGroupName=log_group)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ResourceAlreadyExistsException":
            return
    except Exception:
        return

    try:
        logs.create_log_stream(logGroupName=log_group, logStreamName=stream_name)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ResourceAlreadyExistsException":
            return
    except Exception:
        return

    event = {
        "timestamp": int(time.time() * 1000),
        "message": json.dumps(payload, sort_keys=True, default=str),
    }
    kwargs: Dict[str, Any] = {
        "logGroupName": log_group,
        "logStreamName": stream_name,
        "logEvents": [event],
    }
    token = _cloudwatch_sequence_tokens.get(key)
    if token:
        kwargs["sequenceToken"] = token

    try:
        resp = logs.put_log_events(**kwargs)
        _cloudwatch_sequence_tokens[key] = resp.get("nextSequenceToken", "")
        return
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code not in {"InvalidSequenceTokenException", "DataAlreadyAcceptedException"}:
            return
    except Exception:
        return

    retry_token = _fetch_log_stream_token(log_group, stream_name)
    retry_kwargs: Dict[str, Any] = {
        "logGroupName": log_group,
        "logStreamName": stream_name,
        "logEvents": [event],
    }
    if retry_token:
        retry_kwargs["sequenceToken"] = retry_token
    try:
        resp = logs.put_log_events(**retry_kwargs)
        _cloudwatch_sequence_tokens[key] = resp.get("nextSequenceToken", "")
    except Exception:
        return


def _emit_structured_observability(
    *,
    component: str,
    event: str,
    request_id: Optional[str] = None,
    dispatch_id: Optional[str] = None,
    tool_name: Optional[str] = None,
    latency_ms: Optional[int] = None,
    error_code: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
    mirror_log_group: Optional[str] = None,
) -> None:
    payload: Dict[str, Any] = {
        "timestamp": _now_z(),
        "component": component,
        "event": event,
        "request_id": str(request_id or ""),
        "dispatch_id": str(dispatch_id or ""),
        "tool_name": str(tool_name or ""),
        "latency_ms": int(max(0, latency_ms or 0)),
        "error_code": str(error_code or ""),
    }
    if extra:
        payload.update(extra)
    logger.info("[OBSERVABILITY] %s", json.dumps(payload, sort_keys=True, default=str))
    if mirror_log_group:
        _emit_cloudwatch_json(mirror_log_group, payload, stream_name="structured-observability")


def _classify_mcp_error(exc: Exception) -> str:
    msg = str(exc).lower()
    if "governance_stale" in msg or "stale" in msg:
        return "governance_stale"
    if "missing governance_hash" in msg:
        return "governance_hash_missing"
    if "not found" in msg:
        return "record_not_found"
    if "timeout" in msg:
        return "mcp_timeout"
    return "mcp_tool_error"


# ---------------------------------------------------------------------------
# AWS client singletons
# ---------------------------------------------------------------------------

_ddb = None
_ssm = None
_ec2 = None
_s3 = None
_eb = None
_sqs = None
_sns = None
_logs = None
_lambda_client = None
_bedrock_agent_runtime = None
_mcp = CoordinationMcpClient()
_secretsmanager = None
_cognito = None
_cloudwatch_sequence_tokens: Dict[Tuple[str, str], str] = {}
_feed_subscriptions_table_available: Optional[bool] = None


def _get_ddb():
    global _ddb
    if _ddb is None:
        _ddb = boto3.client(
            "dynamodb",
            region_name=DYNAMODB_REGION,
            config=Config(retries={"max_attempts": 5, "mode": "standard"}),
        )
    return _ddb


def _get_ssm():
    global _ssm
    if _ssm is None:
        _ssm = boto3.client(
            "ssm",
            region_name=SSM_REGION,
            config=Config(retries={"max_attempts": 5, "mode": "standard"}),
        )
    return _ssm


def _get_ec2():
    global _ec2
    if _ec2 is None:
        _ec2 = boto3.client(
            "ec2",
            region_name=SSM_REGION,
            config=Config(retries={"max_attempts": 5, "mode": "standard"}),
        )
    return _ec2


def _get_s3():
    global _s3
    if _s3 is None:
        _s3 = boto3.client(
            "s3",
            region_name=DYNAMODB_REGION,
            config=Config(retries={"max_attempts": 5, "mode": "standard"}),
        )
    return _s3


_GOVERNANCE_STORE = None
_GOVERNANCE_STORE_KEY = None


def _governance_store(s3: Any = None):
    """DVP-TSK-B22 (isolation W4h): governance/ object access goes through content_store.

    governance/ is ONE shared corpus held only in the PROD content bucket on BOTH planes (io, DOC-EF4BC758CCC9,
    2026-10-13), so this store takes GOVERNANCE_CONTENT_BUCKET (no environment suffix) and unprefixed keys instead of
    ContentStore.from_env, whose CONTENT_BUCKET / S3_ENV_PREFIX are per-environment. CONTENT_STORE_MODE=dual writes that
    bucket AND S3_BUCKET (legacy); CONTENT_STORE_READ=legacy keeps every read on S3_BUCKET. Mode legacy, or no
    GOVERNANCE_CONTENT_BUCKET, behaves exactly like a raw s3 call on S3_BUCKET. Rebuilt when the client or config changes.
    """
    global _GOVERNANCE_STORE, _GOVERNANCE_STORE_KEY
    client = s3 if s3 is not None else _get_s3()
    mode = (os.environ.get("CONTENT_STORE_MODE") or "legacy").strip().lower()
    content_bucket = (os.environ.get("GOVERNANCE_CONTENT_BUCKET") or "").strip()
    read_mode = (os.environ.get("CONTENT_STORE_READ") or "auto").strip().lower()
    if not content_bucket:
        mode = "legacy"  # no shared bucket configured: stay on the legacy bucket rather than raise
    cfg = (mode, content_bucket, read_mode, S3_BUCKET)
    if _GOVERNANCE_STORE is None or _GOVERNANCE_STORE.s3 is not client or _GOVERNANCE_STORE_KEY != cfg:
        try:
            from content_store import ContentStore  # shipped to the function root by .build_extras
        except ImportError:  # local tests: the canonical shared-layer copy
            from enceladus_shared.content_store import ContentStore
        _GOVERNANCE_STORE = ContentStore(
            client,
            mode=mode,
            content_bucket=content_bucket,
            legacy_bucket=S3_BUCKET,
            legacy_key_prefix="",
            read_mode=read_mode,
        )
        _GOVERNANCE_STORE_KEY = cfg
    return _GOVERNANCE_STORE


def _get_eb():
    global _eb
    if _eb is None:
        _eb = boto3.client(
            "events",
            region_name=DYNAMODB_REGION,
            config=Config(retries={"max_attempts": 3, "mode": "standard"}),
        )
    return _eb


def _get_sqs():
    global _sqs
    if _sqs is None:
        _sqs = boto3.client(
            "sqs",
            region_name=DYNAMODB_REGION,
            config=Config(retries={"max_attempts": 3, "mode": "standard"}),
        )
    return _sqs


def _get_sns():
    global _sns
    if _sns is None:
        _sns = boto3.client(
            "sns",
            region_name=DYNAMODB_REGION,
            config=Config(retries={"max_attempts": 3, "mode": "standard"}),
        )
    return _sns


def _get_logs():
    global _logs
    if _logs is None:
        _logs = boto3.client(
            "logs",
            region_name=DYNAMODB_REGION,
            config=Config(retries={"max_attempts": 3, "mode": "standard"}),
        )
    return _logs


def _get_lambda_client():
    global _lambda_client
    if _lambda_client is None:
        _lambda_client = boto3.client(
            "lambda",
            region_name=DYNAMODB_REGION,
            config=Config(retries={"max_attempts": 2, "mode": "standard"}),
        )
    return _lambda_client


def _get_bedrock_agent_runtime():
    global _bedrock_agent_runtime
    if _bedrock_agent_runtime is None:
        _bedrock_agent_runtime = boto3.client(
            "bedrock-agent-runtime",
            region_name=BEDROCK_AGENT_RUNTIME_REGION,
            config=Config(retries={"max_attempts": 3, "mode": "standard"}),
        )
    return _bedrock_agent_runtime


def _feed_subscriptions_enabled() -> bool:
    global _feed_subscriptions_table_available
    if _feed_subscriptions_table_available is not None:
        return _feed_subscriptions_table_available

    if not FEED_SUBSCRIPTIONS_TABLE:
        _feed_subscriptions_table_available = False
        logger.info("[INFO] Feed subscription operations disabled: FEED_SUBSCRIPTIONS_TABLE unset.")
        return False

    try:
        _get_ddb().describe_table(TableName=FEED_SUBSCRIPTIONS_TABLE)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "Unknown")
        if code == "ResourceNotFoundException":
            _feed_subscriptions_table_available = False
            logger.info(
                "[INFO] Feed subscription operations disabled: table '%s' not found.",
                FEED_SUBSCRIPTIONS_TABLE,
            )
            return False
        if code in {"AccessDeniedException", "UnauthorizedOperation"}:
            _feed_subscriptions_table_available = False
            logger.warning(
                "Feed subscription operations disabled: missing DescribeTable access for '%s'.",
                FEED_SUBSCRIPTIONS_TABLE,
            )
            return False
        raise

    _feed_subscriptions_table_available = True
    return True


def _get_secretsmanager():
    global _secretsmanager
    if _secretsmanager is None:
        _secretsmanager = boto3.client(
            "secretsmanager",
            region_name=SECRETS_REGION,
            config=Config(retries={"max_attempts": 3, "mode": "standard"}),
        )
    return _secretsmanager


def _resolve_cognito_region() -> str:
    configured = str(COGNITO_REGION or "").strip()
    if configured:
        return configured
    pool = str(COGNITO_USER_POOL_ID or "").strip()
    if "_" in pool:
        return pool.split("_", 1)[0]
    return "us-east-1"


def _get_cognito():
    global _cognito
    if _cognito is None:
        _cognito = boto3.client(
            "cognito-idp",
            region_name=_resolve_cognito_region(),
            config=Config(retries={"max_attempts": 3, "mode": "standard"}),
        )
    return _cognito


# ---------------------------------------------------------------------------
# ENC-TSK-M27: GitHub App installation-token path (io-queue paused-approvals
# read). Same App/JWT/installation-token flow as
# backend/lambda/deploy_decide/lambda_function.py -- reused here rather than
# duplicated-and-diverged; no new GitHub credential is minted for this Lambda.
# ---------------------------------------------------------------------------

# ENC-TSK-T63-0C (BRD DOC-DAA271DB76AF 5.1 / D-09): this function no longer carries
# its own App JWT and installation-token mint. It calls the one shared mint with a
# scope: the repository it reads and `actions: read`, nothing wider.
#
# Packaging (recorded in the pull request): the shared layer this function runs is
# enceladus-shared:15, published 2026-10-11, which predates the scoped mint. The
# build therefore vendors the one source file (.build_extras) to the function root
# as the module `github_app_auth`; it is found ahead of the layer, so the scoped
# call works without waiting for a new layer version. It imports
# enceladus_shared.aws_clients from the layer, as the layer's own copy does. When a
# layer version that carries the scoped mint is pinned, the vendored line goes and
# the fallback import below takes over. Source tree and tests use the fallback.
try:
    from github_app_auth import CREATE_REPOSITORY_SCOPE as _CREATE_REPOSITORY_SCOPE
    from github_app_auth import GitHubAppConfig as _GitHubAppConfig
    from github_app_auth import ScopedMintRefusedError as _ScopedMintRefusedError
    from github_app_auth import get_installation_token as _shared_get_installation_token
except ImportError:  # source tree, tests, or after the layer carries the scoped mint
    from enceladus_shared.github_app_auth import CREATE_REPOSITORY_SCOPE as _CREATE_REPOSITORY_SCOPE
    from enceladus_shared.github_app_auth import GitHubAppConfig as _GitHubAppConfig
    from enceladus_shared.github_app_auth import ScopedMintRefusedError as _ScopedMintRefusedError
    from enceladus_shared.github_app_auth import get_installation_token as _shared_get_installation_token


# ENC-TSK-T64-0A (BRD DOC-DAA271DB76AF 5.2): the repo registry's one resolver. The build
# vendors its single source (shared_layer/python/enceladus_shared/code_repos.py) to the function
# root through .build_extras, so no layer publish is needed; source tree and tests take the fallback.
try:
    import code_repos as _code_repos
except ImportError:  # source tree, tests, or once a layer carrying it is pinned
    from enceladus_shared import code_repos as _code_repos

# ENC-TSK-T66-0A (BRD DOC-DAA271DB76AF 5.5, D-24, A-14): the delivery lease. Same packaging as above:
# one source in the shared layer, vendored to the function root by .build_extras.
try:
    import delivery_lease as _delivery_lease
except ImportError:  # source tree, tests, or once a layer carrying it is pinned
    from enceladus_shared import delivery_lease as _delivery_lease

# ENC-TSK-U34: the repo_add card. Same packaging.
try:
    import repo_add as _repo_add
except ImportError:  # source tree, tests, or once a layer carrying it is pinned
    from enceladus_shared import repo_add as _repo_add


def _github_queue_scope() -> Dict[str, Any]:
    """Scope of the io-queue reads: the one repository, actions read."""
    return {
        "repositories": [GITHUB_QUEUE_REPO.split("/")[-1]],
        "permissions": {"actions": "read"},
    }


def _get_github_installation_token() -> str:
    config = _GitHubAppConfig(
        app_id=GITHUB_APP_ID,
        installation_id=GITHUB_INSTALLATION_ID,
        private_key_secret=GITHUB_PRIVATE_KEY_SECRET,
        region=SECRETS_REGION,
    )
    return _shared_get_installation_token(config, scope=_github_queue_scope())


def _github_queue_api_get(path: str) -> Tuple[int, Any]:
    """Read-only GitHub REST GET with installation-token auth. Callers in this
    module use this exclusively for GET paths (actions/runs, pending_deployments)
    -- ENC-TSK-M27 AC3 adds no write-capable GitHub call."""
    token = _get_github_installation_token()
    url = f"https://api.github.com{path}"
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read().decode())
        except Exception:
            return exc.code, {"error": str(exc)}
    except Exception as exc:
        return 0, {"error": str(exc)}


# ---------------------------------------------------------------------------
# Auth (same Cognito cookie validation pattern as existing Enceladus Lambdas)
# ---------------------------------------------------------------------------

_jwks_cache: Dict[str, Any] = {}
_jwks_fetched_at: float = 0.0
_JWKS_TTL = 3600.0


def _bearer_token(headers: Dict[str, Any]) -> Optional[str]:
    auth_header = (
        headers.get("authorization")
        or headers.get("Authorization")
        or ""
    )
    if isinstance(auth_header, str):
        parts = auth_header.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
            return parts[1].strip()
    return None


def _has_bearer(headers: Dict[str, Any]) -> bool:
    return _bearer_token(headers) is not None


def _extract_token(event: Dict[str, Any]) -> Optional[str]:
    headers = event.get("headers") or {}
    bearer = _bearer_token(headers)
    if bearer:
        return bearer

    cookie_header = headers.get("cookie") or headers.get("Cookie") or ""
    cookie_parts: List[str] = []
    if cookie_header:
        cookie_parts.extend(part.strip() for part in cookie_header.split(";") if part.strip())

    event_cookies = event.get("cookies") or []
    if isinstance(event_cookies, list):
        cookie_parts.extend(part.strip() for part in event_cookies if isinstance(part, str) and part.strip())
    elif isinstance(event_cookies, str) and event_cookies.strip():
        cookie_parts.append(event_cookies.strip())

    for part in cookie_parts:
        if part.startswith("enceladus_id_token="):
            return part[len("enceladus_id_token=") :]
    return None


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
        if not _JWT_AVAILABLE:
            new_cache[kid] = key_data
        else:
            new_cache[kid] = RSAAlgorithm.from_jwk(json.dumps(key_data))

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

    key = _get_jwks().get(kid)
    if key is None:
        raise ValueError("Token key ID not found in JWKS")

    try:
        claims = jwt.decode(
            token,
            key,
            algorithms=["RS256"],
            options={"verify_exp": True, "verify_aud": False},
        )
    except jwt.ExpiredSignatureError:
        raise ValueError("Token has expired. Please sign in again.")
    except jwt.PyJWTError as exc:
        raise ValueError(f"Token validation failed: {exc}") from exc

    expected_issuer = ""
    if COGNITO_USER_POOL_ID:
        region = COGNITO_USER_POOL_ID.split("_", 1)[0]
        expected_issuer = f"https://cognito-idp.{region}.amazonaws.com/{COGNITO_USER_POOL_ID}"
    token_issuer = str(claims.get("iss") or "").strip()
    if expected_issuer and token_issuer and not hmac.compare_digest(token_issuer, expected_issuer):
        raise ValueError("Token issuer mismatch.")

    expected_client_id = str(COGNITO_CLIENT_ID or "").strip()
    if expected_client_id:
        token_use = str(claims.get("token_use") or "").strip().lower()
        aud = str(claims.get("aud") or "").strip()
        client_id = str(claims.get("client_id") or "").strip()
        if token_use == "id":
            if not hmac.compare_digest(aud, expected_client_id):
                raise ValueError("Token audience mismatch.")
        elif token_use == "access":
            if not hmac.compare_digest(client_id, expected_client_id):
                raise ValueError("Token client_id mismatch.")
        elif not (
            (aud and hmac.compare_digest(aud, expected_client_id))
            or (client_id and hmac.compare_digest(client_id, expected_client_id))
        ):
            raise ValueError("Token client mismatch.")

    return claims


def _get_client_ip(event: Dict[str, Any]) -> str:
    """Extract client IP from Lambda event for observability logging."""
    rc = (event.get("requestContext") or {}).get("http") or event.get("requestContext") or {}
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
    logger.warning("[AUTH_FAILURE] %s", json.dumps(payload, sort_keys=True, default=str))


# DVP-TSK-A17 (E4-R14): hub token exchange glue. A HubExchange principal is a
# short-lived, HMAC-signed human principal minted by POST /hub/exchange from an
# allow-listed issuer's ID token. It is accepted ONLY on these human hub routes
# (escalations list/feed + approve/deny decide); every other route refuses it,
# so it can never reach the MCP path or any other io-session surface.
_HUB_PRINCIPAL_ROUTES = (
    ("GET", re.compile(r"/api/v1/coordination/escalations")),
    ("POST", re.compile(r"/api/v1/coordination/escalations/[a-z0-9_\-]+/[A-Za-z0-9\-]+/(approve|deny)")),
)
_ESCALATION_DECIDE_PATH_RE = re.compile(
    r"/api/v1/coordination/escalations/([a-z0-9_\-]+)/([A-Za-z0-9\-]+)/(approve|deny)"
)
_HUB_CORS_PATH_RE = re.compile(
    r"/api/v1/coordination/(hub/exchange|escalations|escalations/[a-z0-9_\-]+/[A-Za-z0-9\-]+/(approve|deny))"
)


def _hub_cors_origin(event: Dict[str, Any], path: str) -> Optional[str]:
    """Allowed shell origin to echo for exchange/list/decide routes, else None."""
    if _hub_exchange is None or not _HUB_CORS_PATH_RE.fullmatch(path or ""):
        return None
    origin = _hub_exchange.cors_origin(event.get("headers"), {CORS_ORIGIN})
    return origin if origin and origin != CORS_ORIGIN else None


def _authenticate_hub_exchange(
    event: Dict[str, Any], token: str
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    method, path = _path_method(event)
    if not any(m == method and rx.fullmatch(path or "") for m, rx in _HUB_PRINCIPAL_ROUTES):
        _log_auth_failure("/coordination", "hub_exchange_route_not_permitted", event)
        return None, _error(403, "The hub exchange principal is not accepted on this route.")
    try:
        hub_claims = _hub_exchange.verify_hub_token(token)
    except _hub_exchange.HubExchangeError as exc:
        _log_auth_failure("/coordination", "hub_exchange_rejected", event, error_detail=exc.reason)
        return None, _error(exc.status, exc.public_message)
    return _hub_exchange.principal_claims(hub_claims), None


def _handle_hub_exchange(event: Dict[str, Any]) -> Dict[str, Any]:
    """POST /api/v1/coordination/hub/exchange -- {id_token} -> short-lived hub principal.

    Public route: the credential is the allow-listed issuer's ID token in the
    body. Refusals are generic (no issuer / identity detail leaks).
    """
    if _hub_exchange is None:
        return _error(503, "Hub exchange is unavailable.")
    try:
        body = _json_body(event)
    except Exception:  # noqa: BLE001
        body = None
    if not isinstance(body, dict):
        return _error(400, "A JSON body with id_token is required.")
    id_token = str(body.get("id_token") or "").strip()
    if not id_token:
        return _error(400, "A JSON body with id_token is required.")
    try:
        result = _hub_exchange.exchange(id_token, _load_escalation_approver_allowlist)
    except _hub_exchange.HubExchangeError as exc:
        _log_auth_failure("/coordination/hub/exchange", "hub_exchange_refused", event, error_detail=exc.reason)
        return _error(exc.status, exc.public_message)
    logger.info("[INFO] hub exchange minted issuer=%s", result.get("issuer"))
    return _response(200, {"success": True, **result})


def _authenticate(event: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    # Optional internal auth path for trusted orchestrators / smoke tests.
    headers = event.get("headers") or {}
    if _hub_exchange is not None:
        hub_token = _hub_exchange.extract_hub_token(headers)
        if hub_token is not None:
            return _authenticate_hub_exchange(event, hub_token)
    internal_key = (
        headers.get("x-coordination-internal-key")
        or headers.get("X-Coordination-Internal-Key")
        or ""
    )
    if internal_key:
        if COORDINATION_INTERNAL_API_KEYS and internal_key in COORDINATION_INTERNAL_API_KEYS:
            return {"auth_mode": "internal-key"}, None
        managed = _load_managed_service_token(internal_key)
        if managed:
            _touch_managed_service_token_usage(managed.get("policy_id", ""))
            _touch_oauth_client_by_service_name(managed.get("service_name", ""))
            return {
                "auth_mode": "managed-token",
                "service_name": managed.get("service_name"),
                "permissions": managed.get("permissions", []),
            }, None

    token = _extract_token(event)
    if not token:
        _log_auth_failure("/coordination", "no_token", event)
        return None, _error(401, "Authentication required. Please sign in.")

    try:
        claims = _verify_token(token)
        # ENC-TSK-U15: the write guard needs to know which credential this was (same order as _extract_token).
        claims["_credential_source"] = "bearer" if _has_bearer(headers) else "cookie"
        return claims, None
    except ValueError as exc:
        _log_auth_failure("/coordination", "token_validation_failed", event,
                          error_detail=str(exc))
        return None, _error(401, str(exc))


def _has_managed_permission(claims: Dict[str, Any], *required: str) -> bool:
    mode = str((claims or {}).get("auth_mode") or "").strip().lower()
    if mode == "internal-key":
        return True
    if mode != "managed-token":
        return False
    perms = {str(p or "").strip().lower() for p in (claims.get("permissions") or [])}
    perms.discard("")
    if "admin" in perms:
        return True
    required_set = {str(name or "").strip().lower() for name in required if str(name or "").strip()}
    if not required_set:
        return bool(perms)
    return not required_set.isdisjoint(perms)


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------


# DVP-TSK-A17: per-request shell origin echoed on the hub routes only (see _hub_cors_origin).
_request_cors: Dict[str, Optional[str]] = {"origin": None}


def _cors_headers() -> Dict[str, str]:
    hub_origin = _request_cors.get("origin")
    return {
        "Access-Control-Allow-Origin": hub_origin or CORS_ORIGIN,
        "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
        "Access-Control-Allow-Headers": (
            "Accept, Authorization, Content-Type, Cookie, X-Coordination-Callback-Token, "
            "X-Coordination-Internal-Key, X-Checkout-Assistant-Key"
        ),
        "Access-Control-Allow-Credentials": "true",
        **({"Vary": "Origin"} if hub_origin else {}),
    }


def _response(status_code: int, payload: Any) -> Dict[str, Any]:
    def _json_default(obj: Any) -> Any:
        if isinstance(obj, Decimal):
            if obj % 1 == 0:
                return int(obj)
            return float(obj)
        raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")

    return {
        "statusCode": status_code,
        "headers": {**_cors_headers(), "Content-Type": "application/json"},
        "body": json.dumps(payload, default=_json_default),
    }


def _error(status_code: int, message: str, **extra: Any) -> Dict[str, Any]:
    code = str(extra.pop("code", "") or "").strip().upper()
    if not code:
        if status_code == 400:
            code = "INVALID_INPUT"
        elif status_code in {401, 403}:
            code = "PERMISSION_DENIED"
        elif status_code == 404:
            code = "NOT_FOUND"
        elif status_code == 409:
            code = "CONFLICT"
        elif status_code == 410:
            code = "GONE"
        elif status_code == 412:
            code = "PRECONDITION_FAILED"
        elif status_code == 422:
            code = "INVALID_INPUT"
        elif status_code == 428:
            code = "PRECONDITION_REQUIRED"
        elif status_code == 429:
            code = "RATE_LIMITED"
        elif status_code >= 500:
            code = "INTERNAL_ERROR"
        else:
            # ENC-TSK-R50 AC6 / ENC-ISS-864: a refusal is the caller's to fix, never INTERNAL_ERROR.
            code = "REQUEST_REJECTED"
    retryable = bool(extra.pop("retryable", status_code >= 500 or code in {"TIMEOUT", "UPSTREAM_ERROR", "DEBOUNCE_ACTIVE"}))
    details = dict(extra)
    body: Dict[str, Any] = {
        "success": False,
        # legacy field retained for backwards compatibility
        "error": message,
        "error_envelope": {
            "code": code,
            "message": message,
            "retryable": retryable,
            "details": details,
        },
    }
    body.update(details)
    return _response(status_code, body)


def _json_body(event: Dict[str, Any]) -> Dict[str, Any]:
    raw = event.get("body")
    if raw in (None, ""):
        return {}

    if event.get("isBase64Encoded"):
        import base64

        raw = base64.b64decode(raw).decode("utf-8")

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON body: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ValueError("JSON body must be an object")
    return parsed


def _path_method(event: Dict[str, Any]) -> Tuple[str, str]:
    method = (event.get("requestContext", {}).get("http", {}).get("method") or event.get("httpMethod") or "").upper()
    path = event.get("rawPath") or event.get("path") or "/"
    return method, path


# ---------------------------------------------------------------------------
# Project metadata cache / ID helpers
# ---------------------------------------------------------------------------

_project_cache: Dict[str, Dict[str, Any]] = {}
_project_cache_at: float = 0.0
_PROJECT_CACHE_TTL = 300.0
_ENCELADUS_MCP_SERVER_MODULE = None
_DISPATCH_PLAN_GENERATOR_MODULE = None
_MCP_RESOURCE_CACHE: Dict[str, str] = {}
_TRACKER_COUNTER_PREFIX = "counter#"


@dataclass
class ProjectMeta:
    project_id: str
    prefix: str


def _load_project_meta(project_id: str) -> ProjectMeta:
    global _project_cache, _project_cache_at
    now = time.time()
    if (now - _project_cache_at) >= _PROJECT_CACHE_TTL:
        _project_cache = {}
        _project_cache_at = now

    if project_id in _project_cache:
        cached = _project_cache[project_id]
        return ProjectMeta(project_id=project_id, prefix=cached["prefix"])

    ddb = _get_ddb()
    try:
        resp = ddb.get_item(
            TableName=PROJECTS_TABLE,
            Key={"project_id": _serialize(project_id)},
            ConsistentRead=True,
            ProjectionExpression="project_id, #pfx",
            ExpressionAttributeNames={"#pfx": "prefix"},
        )
    except (BotoCoreError, ClientError) as exc:
        raise RuntimeError(f"Failed reading projects table: {exc}") from exc

    item = resp.get("Item")
    if not item:
        raise ValueError(f"Project '{project_id}' is not registered")

    plain = _deserialize(item)
    prefix = str(plain.get("prefix") or "").upper()
    if not re.fullmatch(r"[A-Z]{3}", prefix):
        raise ValueError(f"Project '{project_id}' has invalid prefix '{prefix}'")

    _project_cache[project_id] = {"prefix": prefix}
    return ProjectMeta(project_id=project_id, prefix=prefix)


def _next_tracker_sequence(project_id: str, record_type: str) -> int:
    def _max_existing_tracker_sequence() -> int:
        max_num = 0
        kwargs: Dict[str, Any] = {
            "TableName": TRACKER_TABLE,
            "KeyConditionExpression": "project_id = :pid AND begins_with(record_id, :rtype_prefix)",
            "ExpressionAttributeValues": {
                ":pid": _serialize(project_id),
                ":rtype_prefix": _serialize(f"{record_type}#"),
            },
            "ProjectionExpression": "item_id",
            "ConsistentRead": True,
        }
        while True:
            query_resp = ddb.query(**kwargs)
            for raw in query_resp.get("Items", []):
                iid = _deserialize(raw).get("item_id", "")
                parts = iid.split("-")
                if len(parts) < 3:
                    continue
                try:
                    n = int(parts[-1])
                except ValueError:
                    continue
                if n > max_num:
                    max_num = n
            last_key = query_resp.get("LastEvaluatedKey")
            if not last_key:
                break
            kwargs["ExclusiveStartKey"] = last_key
        return max_num

    ddb = _get_ddb()
    counter_key = {
        "project_id": _serialize(project_id),
        "record_id": _serialize(f"{_TRACKER_COUNTER_PREFIX}{record_type}"),
    }
    seed_num = 0
    try:
        counter_item = ddb.get_item(
            TableName=TRACKER_TABLE,
            Key=counter_key,
            ConsistentRead=True,
        ).get("Item")
        if not counter_item:
            seed_num = _max_existing_tracker_sequence()

        update_resp = ddb.update_item(
            TableName=TRACKER_TABLE,
            Key=counter_key,
            UpdateExpression=(
                "SET next_num = if_not_exists(next_num, :seed) + :one, "
                "record_type = if_not_exists(record_type, :counter_type), "
                "item_id = if_not_exists(item_id, :counter_item_id)"
            ),
            ExpressionAttributeValues={
                ":seed": _serialize(seed_num),
                ":one": _serialize(1),
                ":counter_type": _serialize("counter"),
                ":counter_item_id": _serialize(f"COUNTER-{record_type.upper()}"),
            },
            ReturnValues="UPDATED_NEW",
        )
    except (BotoCoreError, ClientError) as exc:
        raise RuntimeError(f"Failed allocating tracker sequence: {exc}") from exc

    attrs = update_resp.get("Attributes", {})
    try:
        return int(attrs.get("next_num", {}).get("N", str(seed_num + 1)))
    except (TypeError, ValueError):
        return seed_num + 1


def _format_sequence(counter: int) -> str:
    """Encode an integer counter into a 3-char record ID sequence (ENC-ISS-132)."""
    if counter < 1:
        raise ValueError(f"Counter must be >= 1, got {counter}")
    if counter <= 999:
        return str(counter).zfill(3)
    offset = counter - 1000
    letter_index = offset // 99
    number = (offset % 99) + 1
    if letter_index > 25:
        raise ValueError(f"Sequence capacity exhausted at counter {counter}")
    return chr(65 + letter_index) + str(number).zfill(2)


def _build_record_id(prefix: str, record_type: str, seq: int) -> str:
    return f"{prefix}-{_TYPE_TO_SEGMENT[record_type]}-{_format_sequence(seq)}"


def _key_for_record_id(record_id: str) -> Tuple[str, str, str]:
    parts = record_id.upper().split("-")
    if len(parts) < 3 or len(parts) > 4:
        raise ValueError(f"Invalid record ID: {record_id}")

    prefix, segment = parts[0], parts[1]
    record_type = _SEGMENT_TO_TYPE.get(segment)
    if not record_type:
        raise ValueError(f"Unsupported record ID segment '{segment}'")

    # Resolve project by prefix from cache (or table scan fallback).
    for project_id, data in _project_cache.items():
        if data.get("prefix") == prefix:
            return project_id, record_type, f"{record_type}#{record_id.upper()}"

    # Slow fallback if prefix cache does not include this project yet.
    ddb = _get_ddb()
    scan = ddb.scan(TableName=PROJECTS_TABLE, ProjectionExpression="project_id, #pfx", ExpressionAttributeNames={"#pfx": "prefix"})
    items = scan.get("Items", [])
    while scan.get("LastEvaluatedKey"):
        scan = ddb.scan(
            TableName=PROJECTS_TABLE,
            ProjectionExpression="project_id, #pfx",
            ExpressionAttributeNames={"#pfx": "prefix"},
            ExclusiveStartKey=scan["LastEvaluatedKey"],
        )
        items.extend(scan.get("Items", []))

    for raw in items:
        row = _deserialize(raw)
        pid = row.get("project_id")
        pfx = str(row.get("prefix") or "").upper()
        if pid and pfx:
            _project_cache[pid] = {"prefix": pfx}
        if pfx == prefix:
            return pid, record_type, f"{record_type}#{record_id.upper()}"

    raise ValueError(f"Unknown project prefix in record ID '{record_id}'")


# ---------------------------------------------------------------------------
# Tracker record helpers
# ---------------------------------------------------------------------------


def _resolve_mcp_server_path() -> str:
    module_file = pathlib.Path(__file__).resolve()
    candidates = [
        ENCELADUS_MCP_SERVER_PATH,
        str(module_file.with_name("server.py")),
    ]
    cwd = pathlib.Path.cwd()
    candidates.extend(
        [
            str(cwd / "tools/enceladus-mcp-server/server.py"),
            str(cwd / "projects/enceladus/tools/enceladus-mcp-server/server.py"),
            str(cwd / "projects/devops/tools/enceladus-mcp-server/server.py"),
        ]
    )
    if len(module_file.parents) > 3:
        candidates.append(str(module_file.parents[3] / "enceladus-mcp-server/server.py"))

    seen: set[str] = set()
    for candidate in candidates:
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)
        if candidate and os.path.isfile(candidate):
            return candidate
    raise RuntimeError(
        "Enceladus MCP server module not found; set ENCELADUS_MCP_SERVER_PATH to server.py"
    )


def _load_mcp_server_module():
    global _ENCELADUS_MCP_SERVER_MODULE
    if _ENCELADUS_MCP_SERVER_MODULE is not None:
        return _ENCELADUS_MCP_SERVER_MODULE

    module_path = _resolve_mcp_server_path()
    spec = importlib.util.spec_from_file_location("enceladus_mcp_server_runtime", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load MCP server module from {module_path}")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    # ENC-TSK-Q47: this process IS the compact-context route host; the module
    # must compose locally and never call its own route back over HTTP.
    setattr(module, "COMPACT_CONTEXT_ROUTE_DISABLED", True)
    _ENCELADUS_MCP_SERVER_MODULE = module
    return _ENCELADUS_MCP_SERVER_MODULE


def _resolve_dispatch_plan_generator_path() -> str:
    candidates = [
        "dispatch_plan_generator.py",
        str(pathlib.Path(__file__).with_name("dispatch_plan_generator.py")),
        str(pathlib.Path(__file__).resolve().parents[3] / "tools/enceladus-mcp-server/dispatch_plan_generator.py"),
        str(pathlib.Path.cwd() / "tools/enceladus-mcp-server/dispatch_plan_generator.py"),
        str(pathlib.Path.cwd() / "projects/enceladus/repo/tools/enceladus-mcp-server/dispatch_plan_generator.py"),
        str(pathlib.Path.cwd() / "projects/enceladus/tools/enceladus-mcp-server/dispatch_plan_generator.py"),
    ]
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            return candidate
    raise RuntimeError(
        "Dispatch plan generator module not found; ensure dispatch_plan_generator.py is packaged with coordination_api"
    )


def _load_dispatch_plan_generator_module():
    global _DISPATCH_PLAN_GENERATOR_MODULE
    if _DISPATCH_PLAN_GENERATOR_MODULE is not None:
        return _DISPATCH_PLAN_GENERATOR_MODULE

    try:
        import dispatch_plan_generator as dispatch_plan_module  # type: ignore

        _DISPATCH_PLAN_GENERATOR_MODULE = dispatch_plan_module
        return _DISPATCH_PLAN_GENERATOR_MODULE
    except ModuleNotFoundError:
        pass

    module_path = _resolve_dispatch_plan_generator_path()
    spec = importlib.util.spec_from_file_location(
        "coordination_dispatch_plan_generator_runtime",
        module_path,
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load dispatch plan generator module from {module_path}")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    _DISPATCH_PLAN_GENERATOR_MODULE = module
    return _DISPATCH_PLAN_GENERATOR_MODULE


def _generate_dispatch_plan_for_request(request_id: str) -> Dict[str, Any]:
    module = _load_dispatch_plan_generator_module()
    generate_fn = getattr(module, "generate_dispatch_plan", None)
    if not callable(generate_fn):
        raise RuntimeError("dispatch_plan_generator module missing generate_dispatch_plan")
    plan = generate_fn(request_id)
    if not isinstance(plan, dict):
        raise RuntimeError("dispatch_plan_generator returned non-object plan")
    return plan


def _ensure_request_dispatch_plan(request: Dict[str, Any], *, persist: bool = False) -> Dict[str, Any]:
    dispatch_plan = request.get("dispatch_plan") or {}
    dispatches = dispatch_plan.get("dispatches") if isinstance(dispatch_plan, dict) else None
    if isinstance(dispatches, list) and dispatches:
        return request

    request_id = str(request.get("request_id") or "").strip()
    if not request_id:
        raise RuntimeError("Cannot generate dispatch_plan without request_id")

    request["dispatch_plan"] = _generate_dispatch_plan_for_request(request_id)
    request.setdefault("dispatch_outcomes", {})
    request["updated_at"] = _now_z()
    request["updated_epoch"] = _unix_now()
    if persist:
        _update_request(request)
    return request


def _resolve_dispatch_entry_from_plan(request: Dict[str, Any], requested_dispatch_id: str) -> Optional[Dict[str, Any]]:
    dispatch_plan = request.get("dispatch_plan") or {}
    dispatches = dispatch_plan.get("dispatches") if isinstance(dispatch_plan, dict) else None
    if not isinstance(dispatches, list) or not dispatches:
        return None

    dispatch_outcomes = request.get("dispatch_outcomes") or {}

    def _outcome_state(dispatch_id: str) -> str:
        outcome = dispatch_outcomes.get(dispatch_id) or {}
        return str(outcome.get("state") or "").strip().lower()

    requested = str(requested_dispatch_id or "").strip()
    if requested:
        for dispatch in dispatches:
            dispatch_id = str(dispatch.get("dispatch_id") or "").strip()
            if dispatch_id != requested:
                continue
            state = _outcome_state(dispatch_id)
            if state in _VALID_TERMINAL_STATES:
                raise ValueError(f"Dispatch '{dispatch_id}' already completed with state '{state}'")
            return dispatch
        raise ValueError(f"Dispatch '{requested}' is not present in request dispatch_plan")

    def _sort_key(entry: Dict[str, Any]) -> Tuple[int, str]:
        try:
            sequence_order = int(entry.get("sequence_order") or 0)
        except (TypeError, ValueError):
            sequence_order = 0
        return sequence_order, str(entry.get("dispatch_id") or "")

    for dispatch in sorted(dispatches, key=_sort_key):
        dispatch_id = str(dispatch.get("dispatch_id") or "").strip()
        if not dispatch_id:
            continue
        if _outcome_state(dispatch_id) in _VALID_TERMINAL_STATES:
            continue
        return dispatch

    raise RuntimeError("All dispatches in dispatch_plan already reached terminal states")


def _parse_mcp_result(result: Any) -> Dict[str, Any]:
    if not isinstance(result, list) or not result:
        raise RuntimeError("MCP tool returned no content")
    payload = result[0]
    text = getattr(payload, "text", None)
    if text is None and isinstance(payload, dict):
        text = payload.get("text")
    if not isinstance(text, str) or not text.strip():
        raise RuntimeError("MCP tool returned empty text payload")
    if text.startswith("ERROR:"):
        raise RuntimeError(text.replace("ERROR:", "", 1).strip())
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"MCP tool returned non-JSON payload: {text[:200]}") from exc
    if isinstance(data, dict):
        if data.get("error"):
            raise RuntimeError(str(data.get("error")))
        return data
    return {"result": data}


def _get_canonical_governance_hash_ddb() -> str:
    """Read governance_hash from the canonical governance-version DDB record (ENC-TSK-I27).

    This record is the single authoritative source written by devops-recompute-governance Lambda,
    which derives the hash from live S3 checksums (HeadObject). It is always consistent with
    live S3 state and never returns a stale frozen hash after a governance/live/* change.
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


def _compute_governance_hash_local() -> str:
    """Read governance hash from authoritative sources (ENC-TSK-I29).

    Resolution order:
      1) Canonical governance-version DDB record (devops-recompute-governance output).
         NOTE (ENC-TSK-Q26 / ENC-ISS-799): live S3-consistent only once that recompute
         has run. Callers on the governance WRITE path reach this helper microseconds
         after their own S3 put, so they necessarily read the PRE-write value;
         _handle_governance_update therefore reports it as governance_hash_pending
         rather than as the post-write truth.
      2) Direct S3 recomputation via MCP server module (live-derived; tie-breaks if DDB
         temporarily behind).

    The docstore-catalog fallback is intentionally removed: it could silently serve a
    frozen hash after a governance/live/* change, violating the complete-mediation
    guarantee (DOC-63420302EF65 §2.3). If both sources fail, callers receive "" which
    propagates as GOVERNANCE_STALE rather than a silently wrong hash.
    """
    try:
        return _get_canonical_governance_hash_ddb()
    except Exception as exc:
        logger.warning(
            "Canonical governance-version DDB unavailable; falling back to live S3 computation: %s", exc
        )

    try:
        module = _load_mcp_server_module()
        compute = getattr(module, "_compute_governance_hash", None)
        if callable(compute):
            try:
                value = compute(force_refresh=True)
            except TypeError:
                value = compute()
            text = str(value or "").strip()
            if text:
                return text
    except Exception as exc:
        logger.warning("MCP-backed live S3 governance hash computation failed: %s", exc)

    logger.error("All governance hash sources failed (canonical DDB + MCP S3); returning empty hash")
    return ""


def _compute_governance_hash_docstore_fallback() -> str:
    """Deprecated: reads from docstore DDB scan (stale after live S3 changes). No longer called.

    Retained for any external callers or tests that reference it directly.
    Use _get_canonical_governance_hash_ddb() or _compute_governance_hash_local() instead.
    """
    ddb = _get_ddb()
    resp = ddb.query(
        TableName=DOCUMENTS_TABLE,
        IndexName="project-updated-index",
        KeyConditionExpression="project_id = :pid",
        ExpressionAttributeValues={":pid": {"S": str(GOVERNANCE_PROJECT_ID)}},
        ScanIndexForward=False,
    )
    items = list(resp.get("Items", []))
    while resp.get("LastEvaluatedKey"):
        resp = ddb.query(
            TableName=DOCUMENTS_TABLE,
            IndexName="project-updated-index",
            KeyConditionExpression="project_id = :pid",
            ExpressionAttributeValues={":pid": {"S": str(GOVERNANCE_PROJECT_ID)}},
            ScanIndexForward=False,
            ExclusiveStartKey=resp["LastEvaluatedKey"],
        )
        items.extend(resp.get("Items", []))

    def _uri_from_file_name(name: str) -> Optional[str]:
        fn = str(name or "").strip()
        if fn == "agents.md":
            return "governance://agents.md"
        if fn.startswith("agents/"):
            return f"governance://{fn}"
        return None

    selected: Dict[str, Dict[str, Any]] = {}
    for raw in items:
        doc = _deserialize(raw)
        if str(doc.get("status") or "").lower() != "active":
            continue
        keywords = [str(k).strip().lower() for k in doc.get("keywords") or [] if str(k).strip()]
        if GOVERNANCE_KEYWORD and GOVERNANCE_KEYWORD.lower() not in keywords:
            continue
        uri = _uri_from_file_name(str(doc.get("file_name") or ""))
        if not uri:
            continue
        existing = selected.get(uri)
        if existing and str(existing.get("updated_at") or "") >= str(doc.get("updated_at") or ""):
            continue
        selected[uri] = doc

    h = hashlib.sha256()
    if not selected:
        h.update(b"enceladus-governance-docstore-empty")
        return h.hexdigest()

    for uri in sorted(selected.keys()):
        doc = selected[uri]
        content_hash = str(doc.get("content_hash") or "").strip()
        if not content_hash:
            content_hash = hashlib.sha256(
                str(doc.get("document_id") or "").encode("utf-8")
            ).hexdigest()
        h.update(uri.encode("utf-8"))
        h.update(b"\n")
        h.update(content_hash.encode("utf-8"))
        h.update(b"\n")

    return h.hexdigest()


def _classify_related(related_ids: Sequence[str]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for rid in related_ids:
        ridu = str(rid).strip().upper()
        parts = ridu.split("-")
        if len(parts) < 3:
            continue
        segment = parts[1]
        rtype = _SEGMENT_TO_TYPE.get(segment)
        if not rtype:
            continue
        field = f"related_{rtype}_ids"
        out.setdefault(field, []).append(ridu)
    return out


def _normalize_string_list(value: Any, field_name: str) -> List[str]:
    """Normalize a string/list[str] into non-empty trimmed strings."""
    if value is None:
        return []
    if isinstance(value, str):
        source = [value]
    elif isinstance(value, list):
        source = value
    else:
        raise ValueError(f"{field_name} must be a string or list of strings")

    out: List[str] = []
    for entry in source:
        if not isinstance(entry, str):
            raise ValueError(f"{field_name} must contain only strings")
        stripped = entry.strip()
        if stripped:
            out.append(stripped)
    return out


def _create_tracker_record_auto(
    project_id: str,
    prefix: str,
    record_type: str,
    title: str,
    description: str,
    priority: str,
    assigned_to: str,
    related_ids: Optional[List[str]] = None,
    status: Optional[str] = None,
    success_metrics: Optional[List[str]] = None,
    acceptance_criteria: Optional[List[str]] = None,
    severity: Optional[str] = None,
    hypothesis: Optional[str] = None,
    *,
    governance_hash: Optional[str] = None,
    coordination_request_id: Optional[str] = None,
    dispatch_id: Optional[str] = None,
    provider: Optional[str] = None,
) -> str:
    normalized_acceptance_criteria = _normalize_string_list(
        acceptance_criteria,
        "acceptance_criteria",
    )
    if record_type == "task" and not normalized_acceptance_criteria:
        raise ValueError(
            "Task creation requires acceptance_criteria with at least one non-empty criterion"
        )

    ddb = _get_ddb()
    now = _now_z()
    for _ in range(5):
        seq = _next_tracker_sequence(project_id, record_type)
        record_id = _build_record_id(prefix, record_type, seq)
        item: Dict[str, Any] = {
            "project_id": project_id,
            "record_id": f"{record_type}#{record_id}",
            "record_type": record_type,
            "item_id": record_id,
            "title": title,
            "description": description,
            "priority": priority,
            "assigned_to": assigned_to,
            "status": status or _DEFAULT_STATUS[record_type],
            "created_at": now,
            "updated_at": now,
            "sync_version": 1,
            "last_update_note": "Created via coordination API",
            "history": [
                {
                    "timestamp": now,
                    "status": "created",
                    "description": f"Created via coordination API: {title}",
                }
            ],
        }
        if related_ids:
            item.update(_classify_related(related_ids))
        if record_type == "feature":
            item["owners"] = [assigned_to]
            if success_metrics:
                item["success_metrics"] = success_metrics
        if record_type == "task":
            item["acceptance_criteria"] = normalized_acceptance_criteria
        if record_type == "issue":
            if severity:
                item["severity"] = severity
            if hypothesis:
                item["hypothesis"] = hypothesis

        try:
            ddb.put_item(
                TableName=TRACKER_TABLE,
                Item={k: _serialize(v) for k, v in {**item, "write_kind": "governed"}.items()},  # ENC-TSK-S47-0B
                ConditionExpression="attribute_not_exists(record_id)",
            )
            return record_id
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                continue
            raise

    raise RuntimeError("Failed allocating tracker record id after retries")


def _append_tracker_history(
    record_id: str,
    status: str,
    note: str,
    *,
    governance_hash: Optional[str] = None,
    coordination_request_id: Optional[str] = None,
    dispatch_id: Optional[str] = None,
    provider: Optional[str] = None,
) -> None:
    _ = governance_hash, coordination_request_id, dispatch_id, provider
    project_id, _record_type, sk = _key_for_record_id(record_id)
    ddb = _get_ddb()
    now = _now_z()
    entry = [{"timestamp": now, "status": status, "description": note[:1000]}]
    ddb.update_item(
        TableName=TRACKER_TABLE,
        Key={"project_id": _serialize(project_id), "record_id": _serialize(sk)},
        UpdateExpression=(
            "SET write_kind = :wk, updated_at = :ts, last_update_note = :note, "
            "sync_version = if_not_exists(sync_version, :zero) + :one, "
            "#history = list_append(if_not_exists(#history, :empty), :entry)"
        ),
        ExpressionAttributeNames={"#history": "history"},
        ExpressionAttributeValues={
            ":wk": {"S": "governed"},
            ":ts": _serialize(now),
            ":note": _serialize(note[:1000]),
            ":zero": _serialize(0),
            ":one": _serialize(1),
            ":empty": _serialize([]),
            ":entry": _serialize(entry),
        },
    )


def _set_tracker_status(
    record_id: str,
    new_status: str,
    note: str,
    expected_prior_status: str,
    *,
    governance_hash: Optional[str] = None,
    coordination_request_id: Optional[str] = None,
    dispatch_id: Optional[str] = None,
    provider: Optional[str] = None,
) -> bool:
    # ENC-ISS-282 / ENC-LSN-044: governed status writes must fail-closed if
    # the record is not in the expected prior state. The caller MUST pass
    # `expected_prior_status` — this function is the highest-blast-radius
    # DynamoDB writer in the codebase (all tracker.set / checkout.advance /
    # coordination lifecycle terminals route through it). A blind write could
    # regress a record from a terminal state to an earlier one if events race.
    # Returns True on successful write, False on CCFX (drift). History is
    # still appended on success only.
    _ = governance_hash, coordination_request_id, dispatch_id, provider
    project_id, record_type, sk = _key_for_record_id(record_id)
    ddb = _get_ddb()
    now = _now_z()
    # ENC-TSK-S94 (ENC-ISS-908): this writer allocated no version_seq, so every
    # status it set -- closes included -- was invisible to the Query on
    # version-seq-index behind GET /api/v1/feed/delta, and a client that missed the
    # push event could not heal the record until its next sequenced write. It also
    # never added closed_count, the gate evidence for component.advance
    # approved -> designed (ENC-FTR-076). Both now ride the write that already
    # happens. The SET fragment stamps write_kind (replacing the local ":wk"
    # assignment) and MUST precede the ADD clause (ENC-TSK-P49). The
    # ConditionExpression and the CCFX-to-False contract below are untouched.
    _vseq_expr, _vseq_vals = sequenced_write_parts(ddb, TRACKER_TABLE)
    # ENC-TSK-S96-0B (ENC-PLN-108 W1.2, ruling D-22): a close through this writer
    # also dates itself. Same predicate as the closed_count ADD below, so the
    # date and the count cannot disagree; spliced inside SET and before that ADD
    # (ENC-TSK-P49). Unlike the sequencing fragment this one is a plain
    # assignment, so it survives every rung of version_seq_ops' import ladder.
    _ca_expr, _ca_vals = closed_at_set_parts(record_type, new_status, now)
    _cc_expr, _cc_vals = closed_count_add_parts(record_type, new_status)
    _update_expr = (
        "SET #status = :new_status, updated_at = :ts, last_update_note = :note, "
        "sync_version = if_not_exists(sync_version, :zero) + :one"
        + _vseq_expr + _ca_expr + _cc_expr
    )
    _attr_values = {
        ":new_status": _serialize(new_status),
        ":expected_prior": _serialize(expected_prior_status),
        ":ts": _serialize(now),
        ":note": _serialize(note[:1000]),
        ":zero": _serialize(0),
        ":one": _serialize(1),
    }
    _attr_values.update(_vseq_vals)
    _attr_values.update(_ca_vals)
    _attr_values.update(_cc_vals)
    try:
        ddb.update_item(
            TableName=TRACKER_TABLE,
            Key={"project_id": _serialize(project_id), "record_id": _serialize(sk)},
            UpdateExpression=_update_expr,
            ConditionExpression="#status = :expected_prior",
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues=_attr_values,
        )
    except ddb.exceptions.ConditionalCheckFailedException:
        logger.warning(
            "coordination_api: _set_tracker_status blocked for %s — expected prior=%s; record is in a different state (race, terminal, or idempotent replay). new_status=%s was NOT written.",
            record_id, expected_prior_status, new_status,
        )
        return False
    _append_tracker_history(
        record_id,
        "worklog",
        note,
        governance_hash=governance_hash,
        coordination_request_id=coordination_request_id,
        dispatch_id=dispatch_id,
        provider=provider,
    )
    return True


def _resolve_project_id_for_prefix(prefix: str) -> Optional[str]:
    normalized_prefix = str(prefix or "").strip().upper()
    if not normalized_prefix:
        return None

    for project_id, data in _project_cache.items():
        if str(data.get("prefix") or "").upper() == normalized_prefix:
            return str(project_id)

    ddb = _get_ddb()
    scan = ddb.scan(
        TableName=PROJECTS_TABLE,
        ProjectionExpression="project_id, #pfx",
        ExpressionAttributeNames={"#pfx": "prefix"},
    )
    items = scan.get("Items", [])
    while scan.get("LastEvaluatedKey"):
        scan = ddb.scan(
            TableName=PROJECTS_TABLE,
            ProjectionExpression="project_id, #pfx",
            ExpressionAttributeNames={"#pfx": "prefix"},
            ExclusiveStartKey=scan["LastEvaluatedKey"],
        )
        items.extend(scan.get("Items", []))

    for raw in items:
        row = _deserialize(raw)
        project_id = str(row.get("project_id") or "").strip()
        project_prefix = str(row.get("prefix") or "").strip().upper()
        if project_id and project_prefix:
            _project_cache[project_id] = {"prefix": project_prefix}
        if project_prefix == normalized_prefix:
            return project_id or None

    return None


def _tracker_record_snapshot(record_id: str) -> Optional[Dict[str, Any]]:
    normalized_id = str(record_id or "").strip().upper()
    parts = normalized_id.split("-")
    if len(parts) != 3:
        return None

    prefix, segment, _num = parts
    segment_alias = "TSK" if segment == "TASK" else segment
    record_type = _SEGMENT_TO_TYPE.get(segment_alias)
    if not record_type:
        return None

    project_id = _resolve_project_id_for_prefix(prefix)
    if not project_id:
        return None

    sk = f"{record_type}#{normalized_id}"

    ddb = _get_ddb()
    try:
        resp = ddb.get_item(
            TableName=TRACKER_TABLE,
            Key={"project_id": _serialize(project_id), "record_id": _serialize(sk)},
            ConsistentRead=True,
        )
    except (BotoCoreError, ClientError) as exc:
        logger.warning("Failed reading tracker snapshot for %s: %s", record_id, exc)
        return None

    item = resp.get("Item")
    if not item:
        return None

    plain = _deserialize(item)
    history = plain.get("history")
    sync_version_raw = plain.get("sync_version")
    try:
        sync_version = int(sync_version_raw)
    except (TypeError, ValueError):
        sync_version = 0

    return {
        "status": str(plain.get("status") or ""),
        "updated_at": str(plain.get("updated_at") or ""),
        "sync_version": sync_version,
        "history_len": len(history) if isinstance(history, list) else 0,
    }


def _get_tracker_record(record_id: str) -> Optional[Dict[str, Any]]:
    normalized_id = str(record_id or "").strip().upper()
    parts = normalized_id.split("-")
    if len(parts) < 3:
        return None

    prefix, segment = parts[0], parts[1]
    segment_alias = "TSK" if segment == "TASK" else segment
    record_type = _SEGMENT_TO_TYPE.get(segment_alias)
    if not record_type:
        return None

    project_id = _resolve_project_id_for_prefix(prefix)
    if not project_id:
        return None

    sk = f"{record_type}#{normalized_id}"
    try:
        resp = _get_ddb().get_item(
            TableName=TRACKER_TABLE,
            Key={"project_id": _serialize(project_id), "record_id": _serialize(sk)},
            ConsistentRead=True,
        )
    except (BotoCoreError, ClientError) as exc:
        logger.warning("Failed reading tracker record for %s: %s", record_id, exc)
        return None

    item = resp.get("Item")
    return _deserialize(item) if item else None


def _collect_tracker_snapshots(record_ids: Sequence[str]) -> Dict[str, Optional[Dict[str, Any]]]:
    snapshots: Dict[str, Optional[Dict[str, Any]]] = {}
    seen: set[str] = set()
    for raw_id in record_ids:
        record_id = str(raw_id or "").strip().upper()
        if not record_id or record_id in seen:
            continue
        seen.add(record_id)
        snapshots[record_id] = _tracker_record_snapshot(record_id)
    return snapshots


def _related_records_mutated(
    before: Dict[str, Optional[Dict[str, Any]]],
    after: Dict[str, Optional[Dict[str, Any]]],
) -> Tuple[bool, List[str]]:
    changed_ids: List[str] = []
    for record_id in sorted(set(before.keys()) | set(after.keys())):
        if before.get(record_id) != after.get(record_id):
            changed_ids.append(record_id)
    return bool(changed_ids), changed_ids


def _requires_related_record_mutation_guard(request: Dict[str, Any], execution_mode: str) -> bool:
    if execution_mode not in {"codex_app_server", "codex_full_auto"}:
        return False

    related = [str(item).strip() for item in (request.get("related_record_ids") or []) if str(item).strip()]
    if not related:
        return False

    constraints = request.get("constraints")
    if not isinstance(constraints, dict):
        constraints = {}

    require_guard = constraints.get("require_related_record_mutation")
    if isinstance(require_guard, bool):
        return require_guard

    allow_noop_success = constraints.get("allow_noop_success")
    if isinstance(allow_noop_success, bool) and allow_noop_success:
        return False

    return True


# ---------------------------------------------------------------------------
# Decomposition + request model helpers
# ---------------------------------------------------------------------------


def _normalize_outcomes(raw: Any) -> List[str]:
    if not isinstance(raw, list):
        raise ValueError("'outcomes' must be a list of strings")
    if not raw:
        raise ValueError("'outcomes' cannot be empty")
    if len(raw) > MAX_OUTCOMES:
        raise ValueError(f"'outcomes' exceeds max count ({MAX_OUTCOMES})")

    normalized: List[str] = []
    for idx, val in enumerate(raw, start=1):
        if not isinstance(val, str):
            raise ValueError(f"Outcome {idx} must be a string")
        text = val.strip()
        if not text:
            raise ValueError(f"Outcome {idx} is empty")
        if len(text) > MAX_OUTCOME_LENGTH:
            raise ValueError(
                f"Outcome {idx} exceeds max length ({MAX_OUTCOME_LENGTH})"
            )
        normalized.append(text)
    return normalized


def _validate_constraints(raw: Any) -> Dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("'constraints' must be an object")
    encoded = json.dumps(raw)
    if len(encoded) > MAX_CONSTRAINT_SIZE:
        raise ValueError("'constraints' payload too large")
    return raw


def _validate_provider_session(raw: Any) -> Dict[str, Any]:
    """Validate provider_session (v0.2) or provider_preferences (v0.3).

    v0.3 adds 'preferred_provider' field. Both field names accepted for
    backward compatibility per contract versioning policy.
    """
    if raw in (None, {}):
        return {}
    if not isinstance(raw, dict):
        raise ValueError("'provider_session'/'provider_preferences' must be an object")

    allowed = {
        "thread_id",
        "fork_from_thread_id",
        "session_id",
        "fork_from_session_id",
        "provider_session_id",
        "model",
        "preferred_provider",
        "interface_mode",
        "permission_mode",
        "allowed_tools",
        "allowed_raw_tools",
        "system_prompt",
        "task_complexity",
        "thinking",
        "stream",
        "batch_eligible",
        "batch_workload_type",
        "deferred_tool_loading",
        "mcp_server_name",
        "eager_load_tools",
    }
    unknown = sorted(k for k in raw.keys() if k not in allowed)
    if unknown:
        raise ValueError(
            f"'provider_preferences' contains unsupported fields: {', '.join(unknown)}"
        )

    out: Dict[str, Any] = {}

    preferred = raw.get("preferred_provider")
    if preferred not in (None, ""):
        if not isinstance(preferred, str):
            raise ValueError("'provider_preferences.preferred_provider' must be a string")
        preferred = preferred.strip().lower()
        if preferred and preferred not in _VALID_PROVIDERS:
            raise ValueError(
                f"Unsupported preferred_provider '{preferred}'. "
                f"Allowed: {sorted(_VALID_PROVIDERS)}"
            )
        if preferred:
            out["preferred_provider"] = preferred

    interface_mode = raw.get("interface_mode")
    if interface_mode not in (None, ""):
        if not isinstance(interface_mode, str):
            raise ValueError("'provider_preferences.interface_mode' must be a string")
        normalized_interface_mode = interface_mode.strip().lower()
        if normalized_interface_mode not in _ENCELADUS_INTERFACE_MODES:
            raise ValueError(
                f"Unsupported interface_mode '{normalized_interface_mode}'. "
                f"Allowed: {sorted(_ENCELADUS_INTERFACE_MODES)}"
            )
        out["interface_mode"] = normalized_interface_mode

    for field in (
        "thread_id",
        "fork_from_thread_id",
        "session_id",
        "fork_from_session_id",
        "provider_session_id",
        "model",
    ):
        value = raw.get(field)
        if value in (None, ""):
            continue
        if not isinstance(value, str):
            raise ValueError(f"'provider_preferences.{field}' must be a string")
        text = value.strip()
        if not text:
            continue
        if len(text) > 240:
            raise ValueError(f"'provider_preferences.{field}' exceeds max length (240)")
        out[field] = text

    if "thread_id" in out and "session_id" in out and out["thread_id"] != out["session_id"]:
        raise ValueError("Specify either 'thread_id' or 'session_id', not conflicting values")
    if (
        "fork_from_thread_id" in out
        and "fork_from_session_id" in out
        and out["fork_from_thread_id"] != out["fork_from_session_id"]
    ):
        raise ValueError(
            "Specify either 'fork_from_thread_id' or 'fork_from_session_id', not conflicting values"
        )
    if "thread_id" in out and "fork_from_thread_id" in out:
        raise ValueError("Specify either 'thread_id' or 'fork_from_thread_id', not both")
    if "session_id" in out and "fork_from_session_id" in out:
        raise ValueError("Specify either 'session_id' or 'fork_from_session_id', not both")

    permission_mode = raw.get("permission_mode")
    if permission_mode not in (None, ""):
        if not isinstance(permission_mode, str):
            raise ValueError("'provider_preferences.permission_mode' must be a string")
        normalized_mode = permission_mode.strip()
        if normalized_mode not in _CLAUDE_PERMISSION_MODES:
            raise ValueError(
                f"Unsupported permission_mode '{normalized_mode}'. "
                f"Allowed: {sorted(_CLAUDE_PERMISSION_MODES)}"
            )
        out["permission_mode"] = normalized_mode

    allowed_tools = raw.get("allowed_tools")
    if allowed_tools not in (None, ""):
        if not isinstance(allowed_tools, list):
            raise ValueError("'provider_preferences.allowed_tools' must be a list of strings")
        normalized_tools: List[str] = []
        for idx, tool_name in enumerate(allowed_tools, start=1):
            if not isinstance(tool_name, str):
                raise ValueError(f"'provider_preferences.allowed_tools[{idx}]' must be a string")
            tool = tool_name.strip()
            if not tool:
                continue
            if len(tool) > 128:
                raise ValueError(f"'provider_preferences.allowed_tools[{idx}]' exceeds max length (128)")
            if tool not in _ENCELADUS_ALLOWED_TOOLS:
                raise ValueError(
                    f"'provider_preferences.allowed_tools[{idx}]' is not an allowlisted Enceladus MCP tool: {tool}"
                )
            if tool not in normalized_tools:
                normalized_tools.append(tool)
        interface_mode_value = str(out.get("interface_mode") or _ENCELADUS_DEFAULT_INTERFACE_MODE)
        if interface_mode_value == "code":
            invalid_code_tools = [
                tool for tool in normalized_tools if tool not in _ENCELADUS_CODE_MODE_TOOLS
            ]
            if invalid_code_tools:
                raise ValueError(
                    "'provider_preferences.allowed_tools' must contain only code-mode meta tools "
                    f"when interface_mode=code. Invalid: {invalid_code_tools}"
                )
        if normalized_tools:
            out["allowed_tools"] = normalized_tools

    allowed_raw_tools = raw.get("allowed_raw_tools")
    if allowed_raw_tools not in (None, ""):
        if not isinstance(allowed_raw_tools, list):
            raise ValueError("'provider_preferences.allowed_raw_tools' must be a list of strings")
        normalized_raw_tools: List[str] = []
        for idx, tool_name in enumerate(allowed_raw_tools, start=1):
            if not isinstance(tool_name, str):
                raise ValueError(f"'provider_preferences.allowed_raw_tools[{idx}]' must be a string")
            tool = tool_name.strip()
            if not tool:
                continue
            if len(tool) > 128:
                raise ValueError(
                    f"'provider_preferences.allowed_raw_tools[{idx}]' exceeds max length (128)"
                )
            if tool not in _ENCELADUS_ALLOWED_RAW_TOOLS:
                raise ValueError(
                    f"'provider_preferences.allowed_raw_tools[{idx}]' is not an allowlisted "
                    f"Enceladus MCP raw tool: {tool}"
                )
            if tool not in normalized_raw_tools:
                normalized_raw_tools.append(tool)
        if normalized_raw_tools:
            out["allowed_raw_tools"] = normalized_raw_tools

    # system_prompt — optional string for Claude system message
    system_prompt = raw.get("system_prompt")
    if system_prompt not in (None, ""):
        if not isinstance(system_prompt, str):
            raise ValueError("'provider_preferences.system_prompt' must be a string")
        if len(system_prompt) > 100_000:
            raise ValueError("'provider_preferences.system_prompt' exceeds max length (100000)")
        out["system_prompt"] = system_prompt

    # task_complexity — drives model routing (simple/standard/complex/critical)
    task_complexity = raw.get("task_complexity")
    if task_complexity not in (None, ""):
        if not isinstance(task_complexity, str):
            raise ValueError("'provider_preferences.task_complexity' must be a string")
        tc = task_complexity.strip().lower()
        if tc not in _CLAUDE_VALID_TASK_COMPLEXITIES:
            raise ValueError(
                f"Unsupported task_complexity '{tc}'. "
                f"Allowed: {sorted(_CLAUDE_VALID_TASK_COMPLEXITIES)}"
            )
        out["task_complexity"] = tc

    # thinking — enable extended thinking (bool or dict with budget_tokens)
    thinking = raw.get("thinking")
    if thinking is not None:
        if isinstance(thinking, bool):
            out["thinking"] = thinking
        elif isinstance(thinking, dict):
            budget = thinking.get("budget_tokens")
            if budget is not None:
                try:
                    budget = int(budget)
                except (TypeError, ValueError):
                    raise ValueError("'provider_preferences.thinking.budget_tokens' must be an integer")
                if budget < CLAUDE_THINKING_BUDGET_MIN or budget > CLAUDE_THINKING_BUDGET_MAX:
                    raise ValueError(
                        f"'provider_preferences.thinking.budget_tokens' must be between "
                        f"{CLAUDE_THINKING_BUDGET_MIN} and {CLAUDE_THINKING_BUDGET_MAX}"
                    )
            out["thinking"] = thinking
        else:
            raise ValueError("'provider_preferences.thinking' must be a boolean or object with budget_tokens")

    # stream — enable streaming response
    stream = raw.get("stream")
    if stream is not None:
        if not isinstance(stream, bool):
            raise ValueError("'provider_preferences.stream' must be a boolean")
        out["stream"] = stream

    batch_eligible = raw.get("batch_eligible")
    if batch_eligible is not None:
        if not isinstance(batch_eligible, bool):
            raise ValueError("'provider_preferences.batch_eligible' must be a boolean")
        out["batch_eligible"] = batch_eligible

    batch_workload_type = raw.get("batch_workload_type")
    if batch_workload_type not in (None, ""):
        if not isinstance(batch_workload_type, str):
            raise ValueError("'provider_preferences.batch_workload_type' must be a string")
        workload = batch_workload_type.strip()
        if len(workload) > 128:
            raise ValueError("'provider_preferences.batch_workload_type' exceeds max length (128)")
        out["batch_workload_type"] = workload

    deferred_tool_loading = raw.get("deferred_tool_loading")
    if deferred_tool_loading is not None:
        if not isinstance(deferred_tool_loading, bool):
            raise ValueError("'provider_preferences.deferred_tool_loading' must be a boolean")
        out["deferred_tool_loading"] = deferred_tool_loading

    mcp_server_name = raw.get("mcp_server_name")
    if mcp_server_name not in (None, ""):
        if not isinstance(mcp_server_name, str):
            raise ValueError("'provider_preferences.mcp_server_name' must be a string")
        out["mcp_server_name"] = mcp_server_name.strip()

    eager_load_tools = raw.get("eager_load_tools")
    if eager_load_tools is not None:
        if not isinstance(eager_load_tools, list):
            raise ValueError("'provider_preferences.eager_load_tools' must be a list")
        out["eager_load_tools"] = [str(t).strip() for t in eager_load_tools if str(t).strip()]

    return out


def _coerce_execution_mode(value: Optional[str]) -> str:
    if not value:
        return "preflight"
    mode = value.strip().lower()
    if mode not in _VALID_EXECUTION_MODES:
        raise ValueError(
            f"Unsupported execution_mode '{value}'. "
            f"Allowed: {sorted(_VALID_EXECUTION_MODES)}"
        )
    if mode == "claude_headless" and not ENABLE_CLAUDE_HEADLESS:
        raise ValueError("claude_headless mode is disabled by environment policy")
    return mode


def _derive_idempotency_key(
    project_id: str,
    initiative_title: str,
    outcomes: Sequence[str],
    requestor_session_id: str,
    explicit: Optional[str] = None,
) -> str:
    if explicit:
        key = explicit.strip()
        if not key:
            raise ValueError("'idempotency_key' cannot be blank when provided")
        if len(key) > 128:
            raise ValueError("'idempotency_key' exceeds max length (128)")
        return key

    digest = hashlib.sha256(
        json.dumps(
            {
                "project_id": project_id,
                "initiative_title": initiative_title,
                "outcomes": list(outcomes),
                "requestor_session_id": requestor_session_id,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    return f"coord-{digest[:32]}"


def _new_request_id() -> str:
    return f"CRQ-{uuid.uuid4().hex[:12].upper()}"


def _new_dispatch_id() -> str:
    return f"DSP-{uuid.uuid4().hex[:12].upper()}"


def _new_callback_token() -> str:
    return uuid.uuid4().hex + uuid.uuid4().hex


def _find_recent_by_idempotency(project_id: str, key: str) -> Optional[Dict[str, Any]]:
    ddb = _get_ddb()
    lower_bound = (_unix_now() - IDEMPOTENCY_WINDOW_SECONDS)
    now_epoch = _unix_now()

    index_candidates = [COORDINATION_GSI_IDEMPOTENCY, "idempotency-index"]
    resp = None
    for index_name in index_candidates:
        try:
            resp = ddb.query(
                TableName=COORDINATION_TABLE,
                IndexName=index_name,
                KeyConditionExpression="idempotency_key = :k AND created_epoch >= :min_epoch",
                FilterExpression="project_id = :pid",
                ExpressionAttributeValues={
                    ":k": _serialize(key),
                    ":pid": _serialize(project_id),
                    ":min_epoch": _serialize(lower_bound),
                },
                ScanIndexForward=False,
                Limit=1,
            )
            break
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "ValidationException" and index_name != index_candidates[-1]:
                continue
            logger.warning("idempotency lookup skipped due to query error: %s", exc)
            return None
        except BotoCoreError as exc:
            logger.warning("idempotency lookup skipped due to query error: %s", exc)
            return None

    if not resp:
        return None

    items = resp.get("Items") or []
    if not items:
        return None
    candidate = _deserialize(items[0])
    expires = int(candidate.get("idempotency_expires_epoch") or 0)
    if expires and expires < now_epoch:
        return None
    return candidate


def _classify_dispatch_failure(exc: Exception) -> Tuple[str, bool]:
    msg = str(exc).lower()
    if any(token in msg for token in ("timeout", "timed out", "socket", "connection reset")):
        return "network_timeout", True
    if any(token in msg for token in ("unreachable", "host", "invocationdoesnotexist", "no such instance")):
        return "host_unavailable", True
    if any(token in msg for token in ("unauthorized", "forbidden", "access denied", "expiredtoken", "invalid api key")):
        return "auth_invalid", False
    if any(token in msg for token in ("schema", "validation", "missing required", "unsupported")):
        return "input_validation", False
    if any(token in msg for token in ("governance", "stale hash", "policy denied")):
        return "governance_stale", False
    return "provider_transient", True


def _retry_backoff_seconds(attempt_number: int) -> int:
    idx = max(0, min(attempt_number - 1, len(_RETRY_BACKOFF_SECONDS) - 1))
    return _RETRY_BACKOFF_SECONDS[idx]


def _release_dispatch_lock(request: Dict[str, Any], reason: str) -> None:
    request["lock_expires_epoch"] = 0
    request["lock_released_at"] = _now_z()
    request["lock_release_reason"] = reason


def _acquire_dispatch_lock(request_id: str, lock_expires_epoch: int) -> bool:
    ddb = _get_ddb()
    now_epoch = _unix_now()
    try:
        ddb.update_item(
            TableName=COORDINATION_TABLE,
            Key=_request_key(request_id),
            UpdateExpression="SET lock_expires_epoch = :lock, updated_epoch = :ts",
            ConditionExpression="attribute_not_exists(lock_expires_epoch) OR lock_expires_epoch <= :now",
            ExpressionAttributeValues={
                ":lock": _serialize(lock_expires_epoch),
                ":ts": _serialize(now_epoch),
                ":now": _serialize(now_epoch),
            },
        )
        return True
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            return False
        raise


def _publish_dead_letter_alert(request: Dict[str, Any], reason: str) -> None:
    if not DEAD_LETTER_SNS_TOPIC_ARN:
        return
    try:
        _get_sns().publish(
            TopicArn=DEAD_LETTER_SNS_TOPIC_ARN,
            Subject=f"[coordination] dead-letter {request.get('request_id')}",
            Message=json.dumps(
                {
                    "request_id": request.get("request_id"),
                    "project_id": request.get("project_id"),
                    "reason": reason,
                    "dispatch_attempts": request.get("dispatch_attempts"),
                    "state": request.get("state"),
                    "timestamp": _now_z(),
                }
            ),
        )
    except Exception as exc:
        logger.warning("dead-letter SNS publish failed: %s", exc)


def _move_to_dead_letter(request: Dict[str, Any], reason: str, failure_class: Optional[str] = None) -> None:
    if request.get("state") != _STATE_DEAD_LETTER:
        _append_state_transition(
            request,
            _STATE_DEAD_LETTER,
            reason,
            extra={"failure_class": failure_class} if failure_class else None,
        )
    _release_dispatch_lock(request, "dead_letter")
    _cleanup_dispatch_host(request, "dead_letter")
    request["result"] = {
        **(request.get("result") or {}),
        "summary": (request.get("result") or {}).get("summary") or reason,
        "dead_letter_reason": reason,
        "failure_class": failure_class,
    }
    _publish_dead_letter_alert(request, reason)



# ---------------------------------------------------------------------------
# Intake debounce queue — record-ID dedup + merge (v0.3 contract §6.1.1)
# ---------------------------------------------------------------------------


def _extract_record_ids_from_body(request_body: Dict[str, Any]) -> set:
    """Extract all tracker record IDs referenced anywhere in an incoming request body."""
    ids: set = set()
    _ID_PATTERN = re.compile(r"\b[A-Z]{3}-(?:TSK|ISS|FTR)-\d{3}(?:-[0-9][A-Z])?\b")

    for rid in request_body.get("related_record_ids") or []:
        if isinstance(rid, str) and rid.strip():
            ids.add(rid.strip().upper())

    for outcome in request_body.get("outcomes") or []:
        if isinstance(outcome, str):
            ids.update(_ID_PATTERN.findall(outcome.upper()))

    constraints = request_body.get("constraints")
    if constraints:
        ids.update(_ID_PATTERN.findall(json.dumps(constraints).upper()))

    return ids


def _extract_record_ids_from_request(request: Dict[str, Any]) -> set:
    """Extract record IDs from a persisted coordination request item."""
    ids: set = set()
    _ID_PATTERN = re.compile(r"\b[A-Z]{3}-(?:TSK|ISS|FTR)-\d{3}(?:-[0-9][A-Z])?\b")

    for rid in request.get("related_record_ids") or []:
        if isinstance(rid, str) and rid.strip():
            ids.add(rid.strip().upper())

    for outcome in request.get("outcomes") or []:
        if isinstance(outcome, str):
            ids.update(_ID_PATTERN.findall(outcome.upper()))

    constraints = request.get("constraints")
    if constraints:
        ids.update(_ID_PATTERN.findall(json.dumps(constraints).upper()))

    fid = request.get("feature_id")
    if fid:
        ids.add(fid.upper())
    for tid in request.get("dispatch_target_task_ids") or []:
        ids.add(str(tid).strip().upper())
    for tid in request.get("task_ids") or []:
        ids.add(tid.upper())
    for iid in request.get("issue_ids") or []:
        ids.add(iid.upper())

    return ids


def _normalize_tracker_record_ids(record_ids: Sequence[Any]) -> List[str]:
    normalized: List[str] = []
    seen: set[str] = set()
    for raw in record_ids:
        record_id = str(raw or "").strip().upper()
        if not record_id or record_id in seen:
            continue
        seen.add(record_id)
        normalized.append(record_id)
    return normalized


def _classify_request_record_ids(record_ids: Sequence[Any]) -> Dict[str, List[str]]:
    classified: Dict[str, List[str]] = {"feature": [], "task": [], "issue": []}
    for record_id in _normalize_tracker_record_ids(record_ids):
        parts = record_id.split("-")
        if len(parts) < 3:
            continue
        segment = parts[1]
        segment = "TSK" if segment == "TASK" else segment
        record_type = _SEGMENT_TO_TYPE.get(segment)
        if record_type in classified:
            classified[record_type].append(record_id)
    return classified


def _find_intake_candidates(project_id: str, now_epoch: int) -> List[Dict[str, Any]]:
    """Find all coordination requests in intake_received state within debounce window."""
    ddb = _get_ddb()
    candidates: List[Dict[str, Any]] = []

    try:
        resp = ddb.query(
            TableName=COORDINATION_TABLE,
            IndexName=COORDINATION_GSI_PROJECT,
            KeyConditionExpression="project_id = :pid AND updated_epoch >= :min_epoch",
            FilterExpression="#s = :intake_state",
            ExpressionAttributeNames={"#s": "state"},
            ExpressionAttributeValues={
                ":pid": _serialize(project_id),
                ":min_epoch": _serialize(now_epoch - DEBOUNCE_WINDOW_SECONDS - 60),
                ":intake_state": _serialize(_STATE_INTAKE_RECEIVED),
            },
            ScanIndexForward=False,
        )
        for raw in resp.get("Items", []):
            item = _deserialize(raw)
            expires = int(item.get("debounce_window_expires_epoch") or 0)
            if expires > now_epoch:
                candidates.append(item)
    except (BotoCoreError, ClientError) as exc:
        logger.warning("intake candidate lookup skipped: %s", exc)

    return candidates


def _dispatch_uses_host_runtime(execution_mode: str) -> bool:
    mode = str(execution_mode or "").strip().lower()
    return mode not in {"claude_agent_sdk", "codex_app_server", "codex_full_auto"}


def _fleet_launch_ready() -> bool:
    return bool(HOST_V2_FLEET_ENABLED and HOST_V2_FLEET_LAUNCH_TEMPLATE_ID)


def _active_host_dispatches(
    project_id: str,
    *,
    current_request_id: str = "",
    instance_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    ddb = _get_ddb()
    now_epoch = _unix_now()
    cutoff = now_epoch - max(HOST_V2_TIMEOUT_SECONDS, 600) - 600
    active: List[Dict[str, Any]] = []
    last_evaluated_key = None

    while True:
        kwargs: Dict[str, Any] = {
            "TableName": COORDINATION_TABLE,
            "IndexName": COORDINATION_GSI_PROJECT,
            "KeyConditionExpression": "project_id = :pid AND updated_epoch >= :cutoff",
            "ExpressionAttributeValues": {
                ":pid": _serialize(project_id),
                ":cutoff": _serialize(cutoff),
            },
            "ScanIndexForward": False,
            "Limit": 50,
        }
        if last_evaluated_key:
            kwargs["ExclusiveStartKey"] = last_evaluated_key
        resp = ddb.query(**kwargs)
        for raw in resp.get("Items", []):
            item = _deserialize(raw)
            rid = str(item.get("request_id") or "")
            if not rid or rid == current_request_id:
                continue
            state = str(item.get("state") or "")
            if state not in {"dispatching", "running"}:
                continue
            execution_mode = str(item.get("execution_mode") or "")
            if not _dispatch_uses_host_runtime(execution_mode):
                continue
            lock_expires_epoch = int(item.get("lock_expires_epoch") or 0)
            if lock_expires_epoch and lock_expires_epoch < now_epoch:
                continue
            dispatch = item.get("dispatch") or {}
            candidate_instance_id = str(dispatch.get("instance_id") or HOST_V2_INSTANCE_ID)
            if instance_id and candidate_instance_id != instance_id:
                continue
            active.append(
                {
                    "request_id": rid,
                    "state": state,
                    "dispatch_id": str(dispatch.get("dispatch_id") or ""),
                    "command_id": str(dispatch.get("command_id") or ""),
                    "instance_id": candidate_instance_id,
                    "lock_expires_epoch": lock_expires_epoch,
                    "execution_mode": execution_mode,
                    "host_kind": str(dispatch.get("host_kind") or "static"),
                }
            )
        last_evaluated_key = resp.get("LastEvaluatedKey")
        if not last_evaluated_key:
            break

    return active


def _count_active_host_dispatches(project_id: str, *, current_request_id: str = "") -> int:
    return len(_active_host_dispatches(project_id, current_request_id=current_request_id))


def _find_active_host_dispatch(
    project_id: str,
    current_request_id: str,
    *,
    instance_id: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    active = _active_host_dispatches(
        project_id,
        current_request_id=current_request_id,
        instance_id=instance_id or HOST_V2_INSTANCE_ID,
    )
    return active[0] if active else None


def _launch_fleet_instance(project_id: str, request_id: str, dispatch_id: str) -> Dict[str, Any]:
    ec2 = _get_ec2()
    name_suffix = dispatch_id.lower().replace("dsp-", "")[:12]
    instance_name = f"{HOST_V2_FLEET_NAME_PREFIX}-{name_suffix}"
    tags = [
        {"Key": "Name", "Value": instance_name},
        {"Key": "enceladus:managed-by", "Value": HOST_V2_FLEET_TAG_MANAGED_BY_VALUE},
        {"Key": "enceladus:project", "Value": str(project_id)},
        {"Key": "enceladus:coordination-request-id", "Value": str(request_id)},
        {"Key": "enceladus:dispatch-id", "Value": str(dispatch_id)},
        {"Key": "enceladus:fleet-node", "Value": "true"},
    ]
    response = ec2.run_instances(
        MinCount=1,
        MaxCount=1,
        LaunchTemplate={
            "LaunchTemplateId": HOST_V2_FLEET_LAUNCH_TEMPLATE_ID,
            "Version": HOST_V2_FLEET_LAUNCH_TEMPLATE_VERSION,
        },
        TagSpecifications=[{"ResourceType": "instance", "Tags": tags}],
        InstanceInitiatedShutdownBehavior="terminate",
    )
    instances = response.get("Instances") or []
    if not instances:
        raise RuntimeError("Fleet launch failed: run_instances returned no instances")
    instance = instances[0]
    instance_id = str(instance.get("InstanceId") or "")
    if not instance_id:
        raise RuntimeError("Fleet launch failed: missing InstanceId")
    return {
        "instance_id": instance_id,
        "launch_template_id": HOST_V2_FLEET_LAUNCH_TEMPLATE_ID,
        "launch_template_version": HOST_V2_FLEET_LAUNCH_TEMPLATE_VERSION,
        "launched_at": _now_z(),
        "dispatch_id": dispatch_id,
        "project_id": project_id,
    }


def _wait_for_fleet_instance_readiness(instance_id: str) -> Dict[str, Any]:
    deadline = time.time() + max(30, HOST_V2_FLEET_READINESS_TIMEOUT_SECONDS)
    poll_seconds = max(3, HOST_V2_FLEET_READINESS_POLL_SECONDS)
    ec2 = _get_ec2()
    ssm = _get_ssm()
    last_state = "unknown"

    while time.time() < deadline:
        try:
            response = ec2.describe_instances(InstanceIds=[instance_id])
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code") or "")
            if code == "InvalidInstanceID.NotFound":
                time.sleep(poll_seconds)
                continue
            raise

        reservations = response.get("Reservations") or []
        if not reservations or not (reservations[0].get("Instances") or []):
            time.sleep(poll_seconds)
            continue
        instance = (reservations[0].get("Instances") or [])[0]
        last_state = str(((instance.get("State") or {}).get("Name") or "unknown")).lower()
        if last_state in {"terminated", "shutting-down", "stopping", "stopped"}:
            raise RuntimeError(f"Fleet instance {instance_id} entered terminal state '{last_state}' before readiness")
        if last_state != "running":
            time.sleep(poll_seconds)
            continue

        info = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}],
            MaxResults=1,
        )
        details = info.get("InstanceInformationList") or []
        if details and str(details[0].get("PingStatus") or "").lower() == "online":
            return {
                "instance_id": instance_id,
                "state": last_state,
                "ssm_ping_status": "Online",
                "ready_at": _now_z(),
            }
        time.sleep(poll_seconds)

    raise RuntimeError(
        f"Fleet instance {instance_id} readiness timeout after {HOST_V2_FLEET_READINESS_TIMEOUT_SECONDS}s "
        f"(last_state={last_state})"
    )


def _cleanup_dispatch_host(request: Dict[str, Any], reason: str) -> Dict[str, Any]:
    dispatch = dict(request.get("dispatch") or {})
    if str(dispatch.get("host_kind") or "").lower() != "fleet":
        return request
    if not HOST_V2_FLEET_AUTO_TERMINATE_ON_TERMINAL:
        dispatch["host_cleanup_state"] = "skipped_by_config"
        dispatch["host_cleanup_reason"] = reason
        dispatch["host_cleanup_at"] = _now_z()
        request["dispatch"] = dispatch
        return request

    cleanup_state = str(dispatch.get("host_cleanup_state") or "")
    if cleanup_state in {"terminated", "already_terminated"}:
        return request

    instance_id = str(dispatch.get("instance_id") or "")
    if not instance_id:
        return request

    try:
        _get_ec2().terminate_instances(InstanceIds=[instance_id])
        dispatch["host_cleanup_state"] = "terminated"
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code") or "")
        if code == "InvalidInstanceID.NotFound":
            dispatch["host_cleanup_state"] = "already_terminated"
        else:
            dispatch["host_cleanup_state"] = "termination_failed"
            dispatch["host_cleanup_error"] = str(exc)
    dispatch["host_cleanup_reason"] = reason
    dispatch["host_cleanup_at"] = _now_z()
    request["dispatch"] = dispatch
    return request


def _sweep_orphan_fleet_hosts(project_id: str) -> Dict[str, Any]:
    if not _fleet_launch_ready():
        return {"enabled": False, "scanned": 0, "terminated": 0, "kept": 0}

    try:
        active_dispatches = _active_host_dispatches(project_id)
    except Exception as exc:
        logger.warning("fleet sweep skipped: unable to read active dispatches (%s)", exc)
        return {"enabled": True, "error": str(exc), "scanned": 0, "terminated": 0, "kept": 0}

    active_instance_ids = {str(item.get("instance_id") or "") for item in active_dispatches if item.get("instance_id")}
    max_age = max(300, HOST_V2_FLEET_INSTANCE_TTL_SECONDS + HOST_V2_FLEET_SWEEP_GRACE_SECONDS)
    now_epoch = _unix_now()
    filters = [
        {"Name": "tag:enceladus:managed-by", "Values": [HOST_V2_FLEET_TAG_MANAGED_BY_VALUE]},
        {"Name": "tag:enceladus:project", "Values": [project_id]},
        {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]},
    ]

    scanned = 0
    kept = 0
    terminate_ids: List[str] = []
    try:
        paginator = _get_ec2().get_paginator("describe_instances")
        for page in paginator.paginate(Filters=filters):
            for reservation in page.get("Reservations") or []:
                for instance in reservation.get("Instances") or []:
                    scanned += 1
                    iid = str(instance.get("InstanceId") or "")
                    if not iid:
                        continue
                    if iid in active_instance_ids:
                        kept += 1
                        continue
                    launched_at = instance.get("LaunchTime")
                    launched_epoch = int(launched_at.timestamp()) if hasattr(launched_at, "timestamp") else now_epoch
                    age_seconds = max(0, now_epoch - launched_epoch)
                    if age_seconds >= max_age:
                        terminate_ids.append(iid)
                    else:
                        kept += 1
    except Exception as exc:
        logger.warning("fleet sweep describe_instances failed: %s", exc)
        return {
            "enabled": True,
            "error": str(exc),
            "scanned": scanned,
            "terminated": 0,
            "kept": kept,
            "active_dispatches": len(active_dispatches),
        }

    terminated = 0
    if terminate_ids:
        try:
            for i in range(0, len(terminate_ids), 50):
                batch = terminate_ids[i : i + 50]
                _get_ec2().terminate_instances(InstanceIds=batch)
                terminated += len(batch)
        except Exception as exc:
            logger.warning("fleet sweep terminate failed: %s", exc)
            return {
                "enabled": True,
                "error": str(exc),
                "scanned": scanned,
                "terminated": terminated,
                "kept": kept,
                "active_dispatches": len(active_dispatches),
            }

    return {
        "enabled": True,
        "scanned": scanned,
        "terminated": terminated,
        "kept": kept,
        "active_dispatches": len(active_dispatches),
    }


def _resolve_host_dispatch_target(
    request: Dict[str, Any],
    execution_mode: str,
    dispatch_id: str,
    *,
    host_allocation: str = "auto",
) -> Dict[str, Any]:
    if not _dispatch_uses_host_runtime(execution_mode):
        return {
            "instance_id": HOST_V2_INSTANCE_ID,
            "host_kind": "managed_session",
            "host_allocation": "managed",
            "host_source": "provider_api",
        }

    allocation = str(host_allocation or "auto").strip().lower()
    if allocation not in {"auto", "static", "fleet"}:
        raise ValueError(f"Unsupported host_allocation '{host_allocation}'")

    if allocation == "static":
        return {
            "instance_id": HOST_V2_INSTANCE_ID,
            "host_kind": "static",
            "host_allocation": "static",
            "host_source": "host_v2",
        }

    fleet_available = _fleet_launch_ready()
    if (allocation == "fleet" or (allocation == "auto" and fleet_available)) and fleet_available:
        project_id = str(request.get("project_id") or "")
        request_id = str(request.get("request_id") or "")
        if HOST_V2_FLEET_SWEEP_ON_DISPATCH:
            sweep_result = _sweep_orphan_fleet_hosts(project_id)
            logger.info("[INFO] fleet orphan sweep result: %s", json.dumps(sweep_result, sort_keys=True))
        active_dispatches = _count_active_host_dispatches(project_id, current_request_id=request_id)
        if HOST_V2_FLEET_MAX_ACTIVE_DISPATCHES > 0 and active_dispatches >= HOST_V2_FLEET_MAX_ACTIVE_DISPATCHES:
            raise RuntimeError(
                "host_fleet_capacity_exceeded:"
                f" active={active_dispatches} max={HOST_V2_FLEET_MAX_ACTIVE_DISPATCHES}"
            )

        launch = _launch_fleet_instance(project_id, request_id, dispatch_id)
        instance_id = launch["instance_id"]
        try:
            readiness = _wait_for_fleet_instance_readiness(instance_id)
        except Exception:
            try:
                _get_ec2().terminate_instances(InstanceIds=[instance_id])
            except Exception:
                logger.warning("failed terminating fleet instance after readiness error: %s", instance_id)
            raise

        return {
            "instance_id": instance_id,
            "host_kind": "fleet",
            "host_allocation": "fleet",
            "host_source": "launch_template",
            "launch_template_id": HOST_V2_FLEET_LAUNCH_TEMPLATE_ID,
            "launch_template_version": HOST_V2_FLEET_LAUNCH_TEMPLATE_VERSION,
            "launched_at": launch.get("launched_at"),
            "ready_at": readiness.get("ready_at"),
            "instance_ttl_seconds": HOST_V2_FLEET_INSTANCE_TTL_SECONDS,
        }

    if allocation == "fleet":
        if HOST_V2_FLEET_FALLBACK_TO_STATIC:
            return {
                "instance_id": HOST_V2_INSTANCE_ID,
                "host_kind": "static",
                "host_allocation": "fleet-fallback-static",
                "host_source": "host_v2",
            }
        raise RuntimeError("host_fleet_unavailable: launch template not configured")

    return {
        "instance_id": HOST_V2_INSTANCE_ID,
        "host_kind": "static",
        "host_allocation": "auto-static",
        "host_source": "host_v2",
    }


def _find_dedup_match(
    project_id: str,
    incoming_record_ids: set,
    now_epoch: int,
) -> Optional[Dict[str, Any]]:
    """Find an existing intake_received request whose record IDs overlap with incoming."""
    if not incoming_record_ids:
        return None

    candidates = _find_intake_candidates(project_id, now_epoch)
    for candidate in candidates:
        existing_ids = _extract_record_ids_from_request(candidate)
        if incoming_record_ids & existing_ids:
            return candidate

    return None


def _merge_requests(
    existing: Dict[str, Any],
    new_body: Dict[str, Any],
    new_requestor_session_id: str,
) -> Dict[str, Any]:
    """Merge a new request body into an existing intake_received request.

    v0.3 contract section 6.1.1 merge rules:
    - initiative_title: concatenated with ' + ' or kept if identical
    - outcomes: union deduplicated by exact string match
    - constraints: deep-merged, later overrides
    - related_record_ids: union set
    - source_sessions: array of all contributing session IDs
    - source_requests: array of original request IDs that were merged
    """
    now = _now_z()
    now_epoch = _unix_now()

    existing_title = existing.get("initiative_title", "")
    new_title = str(new_body.get("initiative_title") or "").strip()
    if new_title and new_title != existing_title:
        merged_title = f"{existing_title} + {new_title}"
        if len(merged_title) > MAX_TITLE_LENGTH * 2:
            merged_title = merged_title[: MAX_TITLE_LENGTH * 2]
    else:
        merged_title = existing_title
    existing["initiative_title"] = merged_title

    existing_outcomes = list(existing.get("outcomes") or [])
    new_outcomes = list(new_body.get("outcomes") or [])
    seen = set(existing_outcomes)
    for outcome in new_outcomes:
        if outcome not in seen:
            existing_outcomes.append(outcome)
            seen.add(outcome)
    existing["outcomes"] = existing_outcomes

    existing_constraints = dict(existing.get("constraints") or {})
    new_constraints = dict(new_body.get("constraints") or {})
    existing_constraints.update(new_constraints)
    existing["constraints"] = existing_constraints

    existing_related = set(existing.get("related_record_ids") or [])
    new_related = set(new_body.get("related_record_ids") or [])
    existing["related_record_ids"] = sorted(existing_related | new_related)

    sessions = list(existing.get("source_sessions") or [])
    original_session = existing.get("requestor_session_id")
    if original_session and original_session not in sessions:
        sessions.append(original_session)
    if new_requestor_session_id and new_requestor_session_id not in sessions:
        sessions.append(new_requestor_session_id)
    existing["source_sessions"] = sessions

    source_requests = list(existing.get("source_requests") or [])
    own_id = existing.get("request_id")
    if own_id and own_id not in source_requests:
        source_requests.append(own_id)
    existing["source_requests"] = source_requests

    existing["debounce_window_expires_epoch"] = now_epoch + DEBOUNCE_WINDOW_SECONDS
    existing["debounce_window_expires"] = (
        dt.datetime.fromtimestamp(
            now_epoch + DEBOUNCE_WINDOW_SECONDS, tz=dt.timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
    )

    history = list(existing.get("state_history") or [])
    history.append({
        "timestamp": now,
        "from": _STATE_INTAKE_RECEIVED,
        "to": _STATE_INTAKE_RECEIVED,
        "reason": f"Merged with incoming request (session={new_requestor_session_id})",
        "meta": {
            "merged_title": new_title,
            "merged_outcomes_count": len(new_outcomes),
            "merged_related_count": len(new_related),
        },
    })
    existing["state_history"] = history

    existing["updated_at"] = now
    existing["updated_epoch"] = now_epoch
    existing["sync_version"] = int(existing.get("sync_version", 0)) + 1
    existing["last_merge_at"] = now

    return existing


def _promote_expired_intake_requests(project_id: str) -> List[str]:
    """Promote intake_received requests whose debounce window has expired to queued.

    On-read promotion pattern: called during create/get to avoid separate scheduler.
    """
    now_epoch = _unix_now()
    promoted: List[str] = []

    try:
        ddb = _get_ddb()
        resp = ddb.query(
            TableName=COORDINATION_TABLE,
            IndexName=COORDINATION_GSI_PROJECT,
            KeyConditionExpression="project_id = :pid AND updated_epoch >= :min_epoch",
            FilterExpression="#s = :intake_state",
            ExpressionAttributeNames={"#s": "state"},
            ExpressionAttributeValues={
                ":pid": _serialize(project_id),
                ":min_epoch": _serialize(now_epoch - DEBOUNCE_WINDOW_SECONDS - 300),
                ":intake_state": _serialize(_STATE_INTAKE_RECEIVED),
            },
            ScanIndexForward=False,
        )
    except (BotoCoreError, ClientError) as exc:
        logger.warning("intake promotion scan skipped: %s", exc)
        return promoted

    for raw in resp.get("Items", []):
        item = _deserialize(raw)
        expires = int(item.get("debounce_window_expires_epoch") or 0)
        if expires > 0 and expires <= now_epoch:
            try:
                _append_state_transition(
                    item,
                    _STATE_QUEUED,
                    "Debounce window expired — promoted to queued",
                    extra={"debounce_expires_epoch": expires, "promoted_at_epoch": now_epoch},
                )
                dispatch_plan_ready = False
                try:
                    item = _ensure_request_dispatch_plan(item, persist=False)
                    dispatches = ((item.get("dispatch_plan") or {}).get("dispatches") or [])
                    dispatch_plan_ready = bool(dispatches)
                except Exception as plan_exc:
                    logger.warning(
                        "dispatch_plan generation failed for promoted request %s: %s",
                        item.get("request_id"),
                        plan_exc,
                    )
                _update_request(item)
                promoted.append(item["request_id"])
                logger.info(
                    "[INFO] promoted intake_received -> queued: %s (dispatch_plan=%s)",
                    item["request_id"],
                    "ready" if dispatch_plan_ready else "missing",
                )
            except Exception as exc:
                logger.warning("failed to promote request %s: %s", item.get("request_id"), exc)

    return promoted


def _decompose_and_create_tracker_artifacts(
    project_id: str,
    initiative_title: str,
    outcomes: Sequence[str],
    request_id: str,
    assigned_to: str,
    dispatch_id: Optional[str] = None,
    provider: Optional[str] = None,
) -> Dict[str, Any]:
    meta = _load_project_meta(project_id)
    governance_hash = _compute_governance_hash_local()
    if not governance_hash:
        raise RuntimeError("Missing governance hash")

    acceptance_criteria = [
        f"Outcome {idx}: {outcome}" for idx, outcome in enumerate(outcomes, start=1)
    ]
    invocation_meta = {
        "governance_hash": governance_hash,
        "coordination_request_id": request_id,
        "dispatch_id": dispatch_id or "",
        "provider": provider or "",
        "timestamp": _now_z(),
    }
    meta_json = json.dumps(invocation_meta, sort_keys=True)

    feature_description = (
        f"Coordination decomposition for request {request_id}. "
        f"Initiative: {initiative_title}. "
        f"Invocation metadata: {meta_json}"
    )

    feature_id = _create_tracker_record_auto(
        project_id=project_id,
        prefix=meta.prefix,
        record_type="feature",
        title=f"{initiative_title[:120]} (coordination request)",
        description=feature_description,
        priority="P1",
        assigned_to=assigned_to,
        success_metrics=acceptance_criteria,
        governance_hash=governance_hash,
        coordination_request_id=request_id,
        dispatch_id=dispatch_id,
        provider=provider,
    )
    _append_tracker_history(
        feature_id,
        "worklog",
        f"MCP_INVOCATION: {meta_json}",
        governance_hash=governance_hash,
        coordination_request_id=request_id,
        dispatch_id=dispatch_id,
        provider=provider,
    )

    task_ids: List[str] = []
    issue_ids: List[str] = []

    for idx, outcome in enumerate(outcomes, start=1):
        task_id = _create_tracker_record_auto(
            project_id=project_id,
            prefix=meta.prefix,
            record_type="task",
            title=f"Execute outcome {idx}: {outcome[:90]}",
            description=(
                f"Generated by coordination request {request_id}. "
                f"Outcome: {outcome}. Invocation metadata: {meta_json}"
            ),
            priority="P1",
            assigned_to=assigned_to,
            related_ids=[feature_id],
            acceptance_criteria=[f"Outcome {idx}: {outcome}"],
            governance_hash=governance_hash,
            coordination_request_id=request_id,
            dispatch_id=dispatch_id,
            provider=provider,
        )
        task_ids.append(task_id)
        _append_tracker_history(
            task_id,
            "worklog",
            f"MCP_INVOCATION: {meta_json}",
            governance_hash=governance_hash,
            coordination_request_id=request_id,
            dispatch_id=dispatch_id,
            provider=provider,
        )

    issue_ids.append(
        _create_tracker_record_auto(
            project_id=project_id,
            prefix=meta.prefix,
            record_type="issue",
            title=f"Coordination risk tracking for {initiative_title[:80]}",
            description=(
                f"Generated for request {request_id} to track dispatch/callback "
                f"orchestration failures. Invocation metadata: {meta_json}"
            ),
            priority="P1",
            assigned_to=assigned_to,
            severity="high",
            hypothesis=(
                "Asynchronous worker execution may fail or return non-deterministic "
                "completion signals without explicit request-state transitions."
            ),
            related_ids=[feature_id, *task_ids],
            governance_hash=governance_hash,
            coordination_request_id=request_id,
            dispatch_id=dispatch_id,
            provider=provider,
        )
    )
    _append_tracker_history(
        issue_ids[0],
        "worklog",
        f"MCP_INVOCATION: {meta_json}",
        governance_hash=governance_hash,
        coordination_request_id=request_id,
        dispatch_id=dispatch_id,
        provider=provider,
    )

    _append_tracker_history(
        feature_id,
        "worklog",
        (
            f"Coordination request {request_id} decomposed into {len(task_ids)} tasks "
            f"and {len(issue_ids)} issue(s)."
        ),
        governance_hash=governance_hash,
        coordination_request_id=request_id,
        dispatch_id=dispatch_id,
        provider=provider,
    )
    for criterion in acceptance_criteria:
        _append_tracker_history(
            feature_id,
            "worklog",
            f"ACCEPTANCE CRITERIA: {criterion} | metadata={meta_json}",
            governance_hash=governance_hash,
            coordination_request_id=request_id,
            dispatch_id=dispatch_id,
            provider=provider,
        )

    return {
        "feature_id": feature_id,
        "task_ids": task_ids,
        "issue_ids": issue_ids,
        "dispatch_target_task_ids": list(task_ids),
        "acceptance_criteria": acceptance_criteria,
        "governance_hash": governance_hash,
    }


def _resolve_issue_linked_task_ids(issue_ids: Sequence[str]) -> List[str]:
    linked_task_ids: List[str] = []
    seen: set[str] = set()
    for issue_id in _normalize_tracker_record_ids(issue_ids):
        issue = _get_tracker_record(issue_id) or {}
        for raw_task_id in issue.get("related_task_ids") or []:
            task_id = str(raw_task_id or "").strip().upper()
            if not task_id or task_id in seen:
                continue
            if task_id.split("-")[1:2] not in (["TSK"], ["TASK"]):
                continue
            seen.add(task_id)
            linked_task_ids.append(task_id)
    return linked_task_ids


def _resolve_request_tracker_artifacts(
    project_id: str,
    initiative_title: str,
    outcomes: Sequence[str],
    request_id: str,
    assigned_to: str,
    related_record_ids: Sequence[str],
) -> Dict[str, Any]:
    related_ids = _normalize_tracker_record_ids(related_record_ids)
    classified = _classify_request_record_ids(related_ids)
    direct_task_ids = list(classified.get("task") or [])
    issue_ids = list(classified.get("issue") or [])

    if direct_task_ids:
        return {
            "feature_id": None,
            "task_ids": [],
            "issue_ids": [],
            "dispatch_target_task_ids": direct_task_ids,
            "acceptance_criteria": [
                f"Outcome {idx}: {outcome}" for idx, outcome in enumerate(outcomes, start=1)
            ],
            "governance_hash": _compute_governance_hash_local(),
        }

    linked_task_ids = _resolve_issue_linked_task_ids(issue_ids)
    if linked_task_ids:
        return {
            "feature_id": None,
            "task_ids": [],
            "issue_ids": [],
            "dispatch_target_task_ids": linked_task_ids,
            "acceptance_criteria": [
                f"Outcome {idx}: {outcome}" for idx, outcome in enumerate(outcomes, start=1)
            ],
            "governance_hash": _compute_governance_hash_local(),
        }

    if issue_ids:
        meta = _load_project_meta(project_id)
        governance_hash = _compute_governance_hash_local()
        if not governance_hash:
            raise RuntimeError("Missing governance hash")

        acceptance_criteria = [
            f"Outcome {idx}: {outcome}" for idx, outcome in enumerate(outcomes, start=1)
        ]
        invocation_meta = {
            "governance_hash": governance_hash,
            "coordination_request_id": request_id,
            "dispatch_id": "",
            "provider": "",
            "timestamp": _now_z(),
        }
        meta_json = json.dumps(invocation_meta, sort_keys=True)
        task_id = _create_tracker_record_auto(
            project_id=project_id,
            prefix=meta.prefix,
            record_type="task",
            title=f"Remediate request: {initiative_title[:90]}",
            description=(
                f"Created from coordination request {request_id} because related issues "
                f"had no linked remediation task. Initiative: {initiative_title}. "
                f"Invocation metadata: {meta_json}"
            ),
            priority="P1",
            assigned_to=assigned_to,
            related_ids=issue_ids,
            acceptance_criteria=acceptance_criteria,
            governance_hash=governance_hash,
            coordination_request_id=request_id,
        )
        _append_tracker_history(
            task_id,
            "worklog",
            f"MCP_INVOCATION: {meta_json}",
            governance_hash=governance_hash,
            coordination_request_id=request_id,
        )
        return {
            "feature_id": None,
            "task_ids": [task_id],
            "issue_ids": [],
            "dispatch_target_task_ids": [task_id],
            "acceptance_criteria": acceptance_criteria,
            "governance_hash": governance_hash,
        }

    return _decompose_and_create_tracker_artifacts(
        project_id=project_id,
        initiative_title=initiative_title,
        outcomes=outcomes,
        request_id=request_id,
        assigned_to=assigned_to,
    )


# ---------------------------------------------------------------------------
# Coordination request persistence helpers
# ---------------------------------------------------------------------------


def _request_key(request_id: str) -> Dict[str, Any]:
    return {"request_id": _serialize(request_id)}


def _append_state_transition(
    request: Dict[str, Any],
    next_state: str,
    reason: str,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    prev = request.get("state")
    if prev not in _TRANSITIONS:
        raise ValueError(f"Unknown current state '{prev}'")
    if next_state not in _TRANSITIONS[prev]:
        raise ValueError(f"Invalid state transition {prev} -> {next_state}")

    now = _now_z()
    transition = {
        "timestamp": now,
        "from": prev,
        "to": next_state,
        "reason": reason,
    }
    if extra:
        transition["meta"] = extra

    history = list(request.get("state_history") or [])
    history.append(transition)

    request["state"] = next_state
    request["state_history"] = history
    request["updated_at"] = now
    request["updated_epoch"] = _unix_now()
    request["sync_version"] = int(request.get("sync_version", 0)) + 1
    transition_meta = extra or {}
    _emit_structured_observability(
        component="coordination_api",
        event="state_transition",
        request_id=str(request.get("request_id") or ""),
        dispatch_id=str(transition_meta.get("dispatch_id") or ""),
        tool_name="state.transition",
        latency_ms=0,
        error_code=str(transition_meta.get("error_code") or transition_meta.get("failure_class") or ""),
        extra={
            "from_state": prev,
            "to_state": next_state,
            "reason": reason,
        },
    )
    return request


def _get_request(request_id: str) -> Optional[Dict[str, Any]]:
    ddb = _get_ddb()
    resp = ddb.get_item(TableName=COORDINATION_TABLE, Key=_request_key(request_id), ConsistentRead=True)
    raw = resp.get("Item")
    if not raw:
        return None
    return _deserialize(raw)


def _put_request(item: Dict[str, Any]) -> None:
    ddb = _get_ddb()
    ddb.put_item(
        TableName=COORDINATION_TABLE,
        Item={k: _serialize(v) for k, v in item.items()},
        ConditionExpression="attribute_not_exists(request_id)",
    )


def _update_request(item: Dict[str, Any]) -> None:
    ddb = _get_ddb()
    ddb.put_item(TableName=COORDINATION_TABLE, Item={k: _serialize(v) for k, v in item.items()})


def _redact_request(item: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(item)
    out.pop("callback_token", None)
    return out


# ---------------------------------------------------------------------------
# SSM dispatch / execution state refresh
# ---------------------------------------------------------------------------


def _build_secret_fetch_commands(
    *,
    provider_label: str,
    secret_id: str,
    exported_var: str,
    exit_code: int,
) -> List[str]:
    escaped_secret_id = json.dumps(secret_id)
    escaped_region = json.dumps(SECRETS_REGION)
    err_file = f"/tmp/coord_secret_err_{provider_label.lower()}.log"
    safe_label = provider_label.upper()

    return [
        "COORD_PREFLIGHT_TS=\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"",
        (
            "if ! command -v aws >/dev/null 2>&1; then "
            f"echo '[ERROR] aws cli not found on host-v2 (required for {safe_label} key load)'; "
            f"echo \"COORDINATION_PREFLIGHT_ERROR={{\\\"stage\\\":\\\"provider_secret\\\",\\\"provider\\\":\\\"{provider_label}\\\",\\\"code\\\":\\\"aws_cli_missing\\\",\\\"secret_ref\\\":\\\"{secret_id}\\\",\\\"secret_arn\\\":\\\"{secret_id}\\\",\\\"failure_reason\\\":\\\"aws_cli_missing\\\",\\\"timestamp\\\":\\\"$COORD_PREFLIGHT_TS\\\"}}\"; "
            f"exit {exit_code}; "
            "fi"
        ),
        f"COORD_SECRET_ID={escaped_secret_id}",
        f"COORD_SECRET_REGION={escaped_region}",
        (
            "COORD_SECRET_ARN=\"$(aws --region \"$COORD_SECRET_REGION\" "
            "secretsmanager describe-secret "
            "--secret-id \"$COORD_SECRET_ID\" "
            f"--query ARN --output text 2>{err_file} || true)\""
        ),
        "if [ -z \"$COORD_SECRET_ARN\" ] || [ \"$COORD_SECRET_ARN\" = \"None\" ]; then COORD_SECRET_ARN=\"$COORD_SECRET_ID\"; fi",
        (
            f"COORD_SECRET_VALUE=\"$(aws --region \"$COORD_SECRET_REGION\" "
            "secretsmanager get-secret-value "
            "--secret-id \"$COORD_SECRET_ID\" "
            "--query SecretString --output text "
            f"2>{err_file} || true)\""
        ),
        (
            "if [ -z \"$COORD_SECRET_VALUE\" ] || [ \"$COORD_SECRET_VALUE\" = \"None\" ]; then "
            f"echo '[ERROR] failed to load {safe_label} key from Secrets Manager'; "
            f"if [ -s {err_file} ]; then tail -n 5 {err_file}; fi; "
            f"echo \"COORDINATION_PREFLIGHT_ERROR={{\\\"stage\\\":\\\"provider_secret\\\",\\\"provider\\\":\\\"{provider_label}\\\",\\\"code\\\":\\\"secret_fetch_failed\\\",\\\"secret_ref\\\":\\\"{secret_id}\\\",\\\"secret_arn\\\":\\\"$COORD_SECRET_ARN\\\",\\\"failure_reason\\\":\\\"secret_fetch_failed\\\",\\\"timestamp\\\":\\\"$COORD_PREFLIGHT_TS\\\"}}\"; "
            f"exit {exit_code}; "
            "fi"
        ),
        f"export {exported_var}=\"$COORD_SECRET_VALUE\"",
        "unset COORD_SECRET_VALUE",
        "unset COORD_SECRET_ARN",
        "unset COORD_SECRET_ID",
        "unset COORD_SECRET_REGION",
        "unset COORD_PREFLIGHT_TS",
        f"rm -f {err_file}",
        "echo 'COORDINATION_PREFLIGHT_PROVIDER_SECRET=pass'",
    ]


def _providers_for_execution_mode(execution_mode: str) -> List[str]:
    if execution_mode in {"codex_full_auto", "codex_app_server"}:
        return ["openai"]
    if execution_mode in {"claude_headless", "claude_agent_sdk"}:
        return ["anthropic"]
    if execution_mode == "bedrock_agent":
        return []  # Bedrock uses IAM role, no API key secrets needed
    return ["openai", "anthropic"]


def _build_dispatch_payload_commands(request: Dict[str, Any], execution_mode: str, dispatch_id: str) -> List[str]:
    provider_refs: List[str] = []
    providers = _providers_for_execution_mode(execution_mode)
    if "openai" in providers and OPENAI_API_KEY_SECRET_ID:
        provider_refs.append(OPENAI_API_KEY_SECRET_ID)
    if "anthropic" in providers and ANTHROPIC_API_KEY_SECRET_ID:
        provider_refs.append(ANTHROPIC_API_KEY_SECRET_ID)

    payload = {
        "coordination_request_id": request["request_id"],
        "dispatch_id": dispatch_id,
        "project_id": request["project_id"],
        "execution_mode": execution_mode,
        "provider_secret_refs": provider_refs,
        "enceladus_mcp_profile_installer": HOST_V2_ENCELADUS_MCP_INSTALLER,
        "enceladus_mcp_bootstrap_mode": "setup_if_missing_once",
        "enceladus_mcp_profile_path": HOST_V2_MCP_PROFILE_PATH,
        "enceladus_mcp_marker_path": HOST_V2_MCP_MARKER_PATH,
        "enceladus_mcp_bootstrap_max_attempts": HOST_V2_MCP_BOOTSTRAP_MAX_ATTEMPTS,
    }
    payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return [
        f"export COORDINATION_REQUEST_ID={json.dumps(request['request_id'])}",
        f"export COORDINATION_DISPATCH_ID={json.dumps(dispatch_id)}",
        f"export COORDINATION_EXECUTION_MODE={json.dumps(execution_mode)}",
        "export COORDINATION_DISPATCH_PAYLOAD_PATH=/tmp/coordination_dispatch_payload.json",
        f"printf %s {shlex.quote(payload_json)} > \"$COORDINATION_DISPATCH_PAYLOAD_PATH\"",
        "echo COORDINATION_DISPATCH_PAYLOAD=$(cat \"$COORDINATION_DISPATCH_PAYLOAD_PATH\")",
        (
            "echo \"{\\\"timestamp\\\":\\\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\\\","
            "\\\"component\\\":\\\"worker_runtime\\\",\\\"event\\\":\\\"dispatch_start\\\","
            "\\\"request_id\\\":\\\"$COORDINATION_REQUEST_ID\\\",\\\"dispatch_id\\\":\\\"$COORDINATION_DISPATCH_ID\\\","
            "\\\"tool_name\\\":\\\"worker_runtime\\\",\\\"latency_ms\\\":0,\\\"error_code\\\":\\\"\\\"}\""
        ),
    ]


def _build_mcp_profile_bootstrap_commands() -> List[str]:
    installer_candidates: List[str] = []
    for candidate in (
        HOST_V2_ENCELADUS_MCP_INSTALLER,
        "tools/enceladus-mcp-server/install_profile.sh",
        "projects/enceladus/repo/tools/enceladus-mcp-server/install_profile.sh",
        "projects/enceladus/tools/enceladus-mcp-server/install_profile.sh",
        "projects/devops/tools/enceladus-mcp-server/install_profile.sh",
    ):
        normalized = str(candidate or "").strip()
        if normalized and normalized not in installer_candidates:
            installer_candidates.append(normalized)

    retry_backoffs = [int(v) for v in HOST_V2_MCP_BOOTSTRAP_RETRY_BACKOFF_SECONDS if int(v) >= 0]
    if not retry_backoffs:
        retry_backoffs = [2, 5, 10]
    max_attempts = max(1, HOST_V2_MCP_BOOTSTRAP_MAX_ATTEMPTS)
    log_path = "/tmp/coordination-mcp-profile.log"

    return [
        f"COORD_MCP_INSTALLER_CANDIDATES_JSON={shlex.quote(json.dumps(installer_candidates, separators=(',', ':')))}",
        f"COORD_MCP_PROFILE_PATH_RAW={json.dumps(HOST_V2_MCP_PROFILE_PATH)}",
        f"COORD_MCP_MARKER_PATH_RAW={json.dumps(HOST_V2_MCP_MARKER_PATH)}",
        (
            "case \"$COORD_MCP_PROFILE_PATH_RAW\" in "
            "/*) COORD_MCP_PROFILE_PATH=\"$COORD_MCP_PROFILE_PATH_RAW\" ;; "
            "*) COORD_MCP_PROFILE_PATH=\"$HOME/$COORD_MCP_PROFILE_PATH_RAW\" ;; "
            "esac"
        ),
        (
            "case \"$COORD_MCP_MARKER_PATH_RAW\" in "
            "/*) COORD_MCP_MARKER_PATH=\"$COORD_MCP_MARKER_PATH_RAW\" ;; "
            "*) COORD_MCP_MARKER_PATH=\"$HOME/$COORD_MCP_MARKER_PATH_RAW\" ;; "
            "esac"
        ),
        "COORD_MCP_SKIP_INSTALL=0",
        (
            "if [ -f \"$COORD_MCP_PROFILE_PATH\" ] "
            "&& grep -q '\"enceladus\"' \"$COORD_MCP_PROFILE_PATH\" 2>/dev/null "
            "&& [ -f \"$COORD_MCP_MARKER_PATH\" ]; then "
            "COORD_MCP_SKIP_INSTALL=1; "
            "echo 'COORDINATION_PREFLIGHT_MCP_PROFILE_MODE=warm_skip'; "
            "fi"
        ),
        "COORD_MCP_INSTALLER=''",
        (
            "if [ \"$COORD_MCP_SKIP_INSTALL\" -eq 0 ]; then "
            "COORD_MCP_INSTALLER=$(python3 -c "
            "'import json,os,sys; "
            "c=json.loads(sys.argv[1]); "
            "print(next((x for x in c if os.path.isfile(x) and os.access(x, os.X_OK)), \"\"))' "
            "\"$COORD_MCP_INSTALLER_CANDIDATES_JSON\"); "
            "fi"
        ),
        (
            "if [ \"$COORD_MCP_SKIP_INSTALL\" -eq 0 ] && [ -z \"$COORD_MCP_INSTALLER\" ]; then "
            "echo '[ERROR] Enceladus MCP installer not found or not executable'; "
            f"echo {shlex.quote('COORDINATION_PREFLIGHT_ERROR=' + json.dumps({'stage': 'mcp', 'code': 'installer_missing'}, sort_keys=True, separators=(',', ':')))}; "
            "exit 23; "
            "fi"
        ),
        f"COORD_MCP_BOOTSTRAP_MAX_ATTEMPTS={max_attempts}",
        (
            f"COORD_MCP_BOOTSTRAP_BACKOFFS={json.dumps(' '.join(str(v) for v in retry_backoffs))}"
        ),
        f"COORD_MCP_PROFILE_LOG={log_path}",
        "COORD_MCP_BOOTSTRAP_DONE=0",
        "COORD_MCP_ATTEMPT=1",
        (
            "if [ \"$COORD_MCP_SKIP_INSTALL\" -eq 0 ]; then "
            "while [ \"$COORD_MCP_ATTEMPT\" -le \"$COORD_MCP_BOOTSTRAP_MAX_ATTEMPTS\" ]; do "
            "if \"$COORD_MCP_INSTALLER\" >\"$COORD_MCP_PROFILE_LOG\" 2>&1; then "
            "COORD_MCP_BOOTSTRAP_DONE=1; break; "
            "fi; "
            "tail -n 40 \"$COORD_MCP_PROFILE_LOG\" || true; "
            "if [ \"$COORD_MCP_ATTEMPT\" -lt \"$COORD_MCP_BOOTSTRAP_MAX_ATTEMPTS\" ]; then "
            "COORD_MCP_BACKOFF=$(python3 -c "
            "'import sys; vals=[int(v) for v in (sys.argv[1] or \"\").split() if v.strip()]; "
            "idx=max(0,min(int(sys.argv[2])-1,len(vals)-1)); "
            "print(vals[idx] if vals else 2)' "
            "\"$COORD_MCP_BOOTSTRAP_BACKOFFS\" \"$COORD_MCP_ATTEMPT\"); "
            "echo \"[WARNING] Enceladus MCP profile bootstrap failed (attempt $COORD_MCP_ATTEMPT); retrying in $COORD_MCP_BACKOFF s\"; "
            "sleep \"$COORD_MCP_BACKOFF\"; "
            "fi; "
            "COORD_MCP_ATTEMPT=$((COORD_MCP_ATTEMPT + 1)); "
            "done; "
            "fi"
        ),
        (
            "if [ \"$COORD_MCP_SKIP_INSTALL\" -eq 0 ] && [ \"$COORD_MCP_BOOTSTRAP_DONE\" -ne 1 ]; then "
            "echo '[ERROR] Enceladus MCP profile bootstrap failed'; "
            "tail -n 40 \"$COORD_MCP_PROFILE_LOG\" || true; "
            f"echo {shlex.quote('COORDINATION_PREFLIGHT_ERROR=' + json.dumps({'stage': 'mcp', 'code': 'bootstrap_failed'}, sort_keys=True, separators=(',', ':')))}; "
            "exit 24; "
            "fi"
        ),
        (
            "if [ ! -f \"$COORD_MCP_PROFILE_PATH\" ] || ! grep -q '\"enceladus\"' \"$COORD_MCP_PROFILE_PATH\"; then "
            "echo '[ERROR] Enceladus MCP profile validation failed'; "
            f"echo {shlex.quote('COORDINATION_PREFLIGHT_ERROR=' + json.dumps({'stage': 'mcp', 'code': 'profile_missing'}, sort_keys=True, separators=(',', ':')))}; "
            "exit 25; "
            "fi"
        ),
        (
            "if [ \"$COORD_MCP_SKIP_INSTALL\" -eq 0 ]; then "
            "mkdir -p \"$(dirname \"$COORD_MCP_MARKER_PATH\")\"; "
            "printf '{\"installed_at\":\"%s\",\"installer\":\"%s\",\"profile\":\"%s\"}\\n' "
            "\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\" \"$COORD_MCP_INSTALLER\" \"$COORD_MCP_PROFILE_PATH\" "
            "> \"$COORD_MCP_MARKER_PATH\"; "
            "echo 'COORDINATION_PREFLIGHT_MCP_PROFILE_MODE=cold_install'; "
            "else "
            "echo 'COORDINATION_PREFLIGHT_MCP_PROFILE_MODE=warm_skip'; "
            "fi"
        ),
        f"echo {shlex.quote('COORDINATION_PREFLIGHT_OK=' + json.dumps({'stage': 'mcp', 'status': 'ok'}, sort_keys=True, separators=(',', ':')))}",
    ]


def _build_provider_rotation_check_commands(execution_mode: str) -> List[str]:
    providers = ",".join(_providers_for_execution_mode(execution_mode))
    script = HOST_V2_PROVIDER_CHECK_SCRIPT
    fallback = "tools/agentcli-host-v2/provider_rotation_check.py"
    return [
        f"COORD_PROVIDER_CHECK_SCRIPT={json.dumps(script)}",
        f"COORD_PROVIDER_CHECK_PROVIDERS={json.dumps(providers)}",
        (
            "if [ -f \"$COORD_PROVIDER_CHECK_SCRIPT\" ]; then "
            "COORD_PROVIDER_CHECK_OUTPUT=\"$(python3 \"$COORD_PROVIDER_CHECK_SCRIPT\" --format json --providers "
            "\"$COORD_PROVIDER_CHECK_PROVIDERS\" --region "
            f"{SECRETS_REGION} 2>/tmp/coord_provider_check.err || true)\"; "
            f"elif [ -f {json.dumps(fallback)} ]; then "
            "COORD_PROVIDER_CHECK_OUTPUT=\"$("
            f"python3 {json.dumps(fallback)} --format json --providers \"$COORD_PROVIDER_CHECK_PROVIDERS\" "
            f"--region {SECRETS_REGION} 2>/tmp/coord_provider_check.err || true)\"; "
            "else "
            "echo '[ERROR] provider rotation check script not found on host-v2'; "
            f"echo {shlex.quote('COORDINATION_PREFLIGHT_ERROR=' + json.dumps({'stage': 'provider_preflight', 'code': 'script_missing'}, sort_keys=True, separators=(',', ':')))}; "
            "exit 21; "
            "fi"
        ),
        (
            "if [ -z \"$COORD_PROVIDER_CHECK_OUTPUT\" ]; then "
            "echo '[ERROR] provider preflight returned empty output'; "
            "if [ -s /tmp/coord_provider_check.err ]; then tail -n 20 /tmp/coord_provider_check.err; fi; "
            f"echo {shlex.quote('COORDINATION_PREFLIGHT_ERROR=' + json.dumps({'stage': 'provider_preflight', 'code': 'empty_output'}, sort_keys=True, separators=(',', ':')))}; "
            "exit 22; "
            "fi"
        ),
        "echo COORDINATION_PROVIDER_PREFLIGHT=$COORD_PROVIDER_CHECK_OUTPUT",
        (
            "python3 -c \"import json,sys; data=json.loads(sys.argv[1]); "
            "sys.exit(0 if data.get('passed') else 1)\" \"$COORD_PROVIDER_CHECK_OUTPUT\" "
            "|| (echo '[ERROR] provider preflight failed'; "
            f"echo {shlex.quote('COORDINATION_PREFLIGHT_ERROR=' + json.dumps({'stage': 'provider_preflight', 'code': 'providers_failed'}, sort_keys=True, separators=(',', ':')))}; "
            "exit 22)"
        ),
        f"echo {shlex.quote('COORDINATION_PREFLIGHT_OK=' + json.dumps({'stage': 'provider_preflight', 'status': 'ok'}, sort_keys=True, separators=(',', ':')))}",
    ]


def _normalize_rotation_tags(raw_tags: Any) -> Dict[str, str]:
    tags: Dict[str, str] = {}
    if not isinstance(raw_tags, list):
        return tags
    for entry in raw_tags:
        if not isinstance(entry, dict):
            continue
        key = str(entry.get("Key") or "").strip()
        value = str(entry.get("Value") or "").strip()
        if key:
            tags[key] = value
    return tags


def _iso_days_until(timestamp: str) -> Optional[int]:
    if not timestamp:
        return None
    try:
        due = dt.datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError:
        return None
    now = dt.datetime.now(dt.timezone.utc)
    return int((due - now).total_seconds() // 86_400)


def _provider_secret_status(provider: str, secret_id: str) -> Dict[str, Any]:
    status = {
        "provider": provider,
        "secret_ref": secret_id,
        "secret_ref_configured": bool(secret_id),
        "secret_status": "missing",
        "secret_arn": None,
        "rotation_policy": None,
        "last_rotated": None,
        "next_rotation_due": None,
        "days_until_rotation_due": None,
        "rotation_warning": None,
    }
    if not secret_id:
        return status
    try:
        resp = _get_secretsmanager().describe_secret(SecretId=secret_id)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "Unknown")
        if code == "ResourceNotFoundException":
            status["secret_status"] = "missing"
        else:
            status["secret_status"] = "error"
        status["error"] = code
        return status
    except BotoCoreError:
        status["secret_status"] = "error"
        status["error"] = "BotoCoreError"
        return status

    tags = _normalize_rotation_tags(resp.get("Tags"))
    status["secret_arn"] = resp.get("ARN")
    status["secret_status"] = "active"
    status["rotation_policy"] = tags.get("rotation_policy")
    status["last_rotated"] = tags.get("last_rotated")
    status["next_rotation_due"] = tags.get("next_rotation_due")
    days = _iso_days_until(tags.get("next_rotation_due", ""))
    status["days_until_rotation_due"] = days
    if days is not None:
        if days < 0:
            status["secret_status"] = "expired"
        status["rotation_warning"] = days <= ROTATION_WARNING_DAYS
    return status


def _provider_secret_readiness() -> Dict[str, Dict[str, Any]]:
    return {
        "openai_codex": _provider_secret_status("openai_codex", OPENAI_API_KEY_SECRET_ID),
        "claude_agent_sdk": _provider_secret_status("claude_agent_sdk", ANTHROPIC_API_KEY_SECRET_ID),
    }


def _extract_provider_api_key(provider: str, secret_string: str) -> Optional[str]:
    raw = str(secret_string or "").strip()
    if not raw:
        return None
    if raw.startswith("{") and raw.endswith("}"):
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if not isinstance(payload, dict):
            return None
        candidates = (
            ("api_key", "key", "token", "openai_api_key")
            if provider == "openai"
            else ("api_key", "anthropic_api_key", "key", "token")
        )
        for field in candidates:
            value = payload.get(field)
            if isinstance(value, str) and value.strip():
                return value.strip()
        return None
    return raw


def _provider_health_probe(provider: str, api_key: str, timeout_seconds: int) -> Tuple[bool, str]:
    if provider == "openai":
        url = "https://api.openai.com/v1/models"
        headers = {"Authorization": f"Bearer {api_key}"}
    elif provider == "anthropic":
        url = "https://api.anthropic.com/v1/models"
        headers = {"x-api-key": api_key, "anthropic-version": ANTHROPIC_API_VERSION}
    else:
        return False, "unsupported_provider"

    req = urllib.request.Request(url=url, method="GET", headers=headers)
    context = ssl.create_default_context(cafile=_CERT_BUNDLE) if _CERT_BUNDLE else None
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds, context=context) as resp:
            code = int(getattr(resp, "status", 0) or 0)
        if 200 <= code < 300:
            return True, f"http_{code}"
        return False, f"http_{code}"
    except urllib.error.HTTPError as exc:
        return False, f"http_{exc.code}"
    except urllib.error.URLError as exc:
        return False, f"url_error:{exc.reason}"
    except Exception as exc:  # pragma: no cover
        return False, f"unexpected:{exc.__class__.__name__}"


def _provider_preflight_fetch_and_probe(
    provider: str,
    secret_id: str,
    timeout_seconds: int = 5,
) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "provider": provider,
        "secret_ref": secret_id,
        "secret_arn": secret_id,
        "checked_at": _now_z(),
        "timeout_seconds": timeout_seconds,
        "ok": False,
        "failure_reason": None,
        "health_check": None,
    }
    try:
        meta = _get_secretsmanager().describe_secret(SecretId=secret_id)
        result["secret_arn"] = str(meta.get("ARN") or secret_id)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "ClientError")
        result["failure_reason"] = f"describe_secret_failed:{code}"
        return result
    except BotoCoreError:
        result["failure_reason"] = "describe_secret_failed:BotoCoreError"
        return result

    try:
        secret_string = (
            _get_secretsmanager().get_secret_value(SecretId=secret_id).get("SecretString") or ""
        )
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "ClientError")
        result["failure_reason"] = f"secret_fetch_failed:{code}"
        return result
    except BotoCoreError:
        result["failure_reason"] = "secret_fetch_failed:BotoCoreError"
        return result

    api_key = _extract_provider_api_key(provider, str(secret_string))
    if not api_key:
        result["failure_reason"] = "secret_value_missing_api_key"
        return result

    ok, health = _provider_health_probe(provider, api_key, timeout_seconds)
    result["ok"] = ok
    result["health_check"] = health
    if not ok:
        result["failure_reason"] = f"provider_health_failed:{health}"
    return result


def _lambda_provider_preflight(execution_mode: str, timeout_seconds: int = 5) -> Dict[str, Any]:
    providers = _providers_for_execution_mode(execution_mode)
    secret_by_provider = {
        "openai": OPENAI_API_KEY_SECRET_ID,
        "anthropic": ANTHROPIC_API_KEY_SECRET_ID,
    }
    results = [
        _provider_preflight_fetch_and_probe(provider, secret_by_provider[provider], timeout_seconds)
        for provider in providers
    ]
    return {
        "checked_at": _now_z(),
        "timeout_seconds": timeout_seconds,
        "passed": all(item.get("ok") for item in results),
        "results": results,
    }


def _fetch_provider_api_key(provider: str, secret_id: str) -> str:
    if not secret_id:
        raise RuntimeError(f"Missing secret reference for provider '{provider}'")
    try:
        secret_string = (
            _get_secretsmanager().get_secret_value(SecretId=secret_id).get("SecretString") or ""
        )
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "ClientError")
        raise RuntimeError(f"Provider secret fetch failed ({provider}): {code}") from exc
    except BotoCoreError as exc:
        raise RuntimeError(f"Provider secret fetch failed ({provider}): {exc.__class__.__name__}") from exc

    api_key = _extract_provider_api_key(provider, str(secret_string))
    if not api_key:
        raise RuntimeError(f"Provider secret missing API key value ({provider})")
    return api_key


def _coerce_openai_max_output_tokens(raw: Any) -> Optional[int]:
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None
    return min(max(value, OPENAI_MAX_OUTPUT_TOKENS_MIN), OPENAI_MAX_OUTPUT_TOKENS_MAX)


def _prepend_managed_session_bootstrap(prompt: str, project_id: str) -> str:
    project = str(project_id or "").strip()
    base_prompt = str(prompt or "").strip()
    if not project:
        return base_prompt
    bootstrap = f"agents.md project={project}"
    if base_prompt.startswith(bootstrap):
        return base_prompt
    if not base_prompt:
        return bootstrap
    return f"{bootstrap}\n\n{base_prompt}"


def _request_dispatch_target_task_ids(request: Dict[str, Any]) -> List[str]:
    target_ids = request.get("dispatch_target_task_ids")
    if target_ids is None:
        target_ids = request.get("task_ids") or []
    return _normalize_tracker_record_ids(target_ids)


def _default_dispatch_prompt(request: Dict[str, Any]) -> str:
    initiative = str(request.get("initiative_title") or "").strip()
    outcomes = [str(item).strip() for item in (request.get("outcomes") or []) if str(item).strip()]
    target_task_ids = _request_dispatch_target_task_ids(request)
    related_record_ids = [
        record_id
        for record_id in _normalize_tracker_record_ids(request.get("related_record_ids") or [])
        if record_id not in set(target_task_ids)
    ]

    lines: List[str] = []
    if initiative:
        lines.append(f"Initiative: {initiative}")
    if target_task_ids:
        lines.append("Dispatch target task IDs:")
        lines.extend(f"- {task_id}" for task_id in target_task_ids)
        lines.append(
            "Treat the listed governed tasks as the primary work units. "
            "Do not create synthetic replacement tasks unless the governed task itself requires a follow-up."
        )
    if related_record_ids:
        lines.append("Related record IDs:")
        lines.extend(f"- {record_id}" for record_id in related_record_ids)
    if outcomes:
        lines.append("Outcomes:")
        lines.extend(f"- {item}" for item in outcomes)
    return "\n".join(lines).strip()


def _read_mcp_resource_text(uri: str) -> str:
    uri = str(uri or "").strip()
    if not uri:
        return ""

    cached = _MCP_RESOURCE_CACHE.get(uri)
    if cached is not None:
        return cached

    text = ""
    try:
        module = _load_mcp_server_module()
        read_resource = getattr(module, "read_resource", None)
        if callable(read_resource):
            value = asyncio.run(read_resource(uri))
            if isinstance(value, str):
                text = value
    except Exception as exc:
        logger.warning("[WARNING] unable to read MCP resource %s: %s", uri, exc)

    text = str(text or "")
    _MCP_RESOURCE_CACHE[uri] = text
    return text


def _list_mcp_governance_resource_uris() -> List[str]:
    try:
        module = _load_mcp_server_module()
        list_resources = getattr(module, "list_resources", None)
        if not callable(list_resources):
            raise RuntimeError("list_resources is unavailable")
        payload = asyncio.run(list_resources())
    except Exception as exc:
        logger.warning("[WARNING] unable to list MCP governance resources dynamically: %s", exc)
        return list(GOVERNANCE_PROMPT_RESOURCE_URIS_FALLBACK)

    uris: List[str] = []
    for item in payload or []:
        uri = getattr(item, "uri", None)
        if uri is None and isinstance(item, dict):
            uri = item.get("uri")
        uri = str(uri or "").strip()
        if uri.startswith("governance://"):
            uris.append(uri)

    if not uris:
        return list(GOVERNANCE_PROMPT_RESOURCE_URIS_FALLBACK)

    ordered = sorted(set(uris))
    prioritized: List[str] = [uri for uri in _GOVERNANCE_PROMPT_PRIORITY_URIS if uri in ordered]
    remainder = [uri for uri in ordered if uri not in prioritized]
    return prioritized + remainder


def _build_mcp_governance_context(project_id: str) -> Dict[str, Any]:
    project = str(project_id or "").strip()
    if not ENABLE_MCP_GOVERNANCE_PROMPT:
        return {
            "loaded": False,
            "source": "disabled",
            "included_uris": [],
            "truncated": False,
            "text": "",
        }
    if not project:
        return {
            "loaded": False,
            "source": "project_missing",
            "included_uris": [],
            "truncated": False,
            "text": "",
        }

    max_chars = max(5000, GOVERNANCE_PROMPT_MAX_CHARS)
    chunks: List[str] = []
    included_uris: List[str] = []
    total_chars = 0
    truncated = False

    for uri in _list_mcp_governance_resource_uris():
        body = _read_mcp_resource_text(uri).strip()
        if not body:
            continue
        chunk = f"### {uri}\n{body}"
        projected = total_chars + len(chunk) + 2
        if projected > max_chars:
            remaining = max_chars - total_chars
            if remaining > 500:
                body_budget = max(0, remaining - len(uri) - 30)
                chunk = f"### {uri}\n{body[:body_budget]}\n[TRUNCATED]"
                chunks.append(chunk)
                included_uris.append(uri)
            truncated = True
            break
        chunks.append(chunk)
        included_uris.append(uri)
        total_chars += len(chunk) + 2

    if not chunks:
        return {
            "loaded": False,
            "source": "mcp_resources",
            "included_uris": [],
            "truncated": False,
            "text": "",
        }

    bundle = (
        "Authoritative governance context loaded via Enceladus MCP resources.\n"
        "Follow this bundle as policy for this managed dispatch.\n\n"
        + "\n\n".join(chunks)
    )
    return {
        "loaded": True,
        "source": "mcp_resources",
        "included_uris": included_uris,
        "truncated": truncated,
        "text": bundle,
    }


def _build_managed_session_prompt(prompt: str, project_id: str) -> Tuple[str, Dict[str, Any]]:
    project = str(project_id or "").strip()
    task_prompt = str(prompt or "").strip()
    fallback_prompt = _prepend_managed_session_bootstrap(task_prompt, project)

    governance = _build_mcp_governance_context(project)
    if not governance.get("loaded"):
        return fallback_prompt, governance

    bootstrap = f"agents.md project={project}" if project else ""
    parts: List[str] = []
    if bootstrap:
        parts.append(bootstrap)
    parts.append(governance.get("text", ""))
    if task_prompt:
        parts.append(f"Dispatch task:\n{task_prompt}")

    return "\n\n".join(part for part in parts if part), governance


def _normalize_openai_schema(schema: Any) -> Any:
    if isinstance(schema, dict):
        normalized: Dict[str, Any] = {}
        for key, value in schema.items():
            if key == "properties" and isinstance(value, dict):
                normalized[key] = {str(prop): _normalize_openai_schema(prop_schema) for prop, prop_schema in value.items()}
                continue
            if key in {"allOf", "anyOf", "oneOf", "prefixItems"} and isinstance(value, list):
                normalized[key] = [_normalize_openai_schema(item) for item in value]
                continue
            if isinstance(value, (dict, list)):
                normalized[key] = _normalize_openai_schema(value)
                continue
            normalized[key] = value

        schema_type = normalized.get("type")
        has_properties = isinstance(normalized.get("properties"), dict)
        is_object_type = schema_type == "object" or (
            isinstance(schema_type, list) and "object" in {str(item) for item in schema_type}
        )
        if (has_properties or is_object_type) and "additionalProperties" not in normalized:
            normalized["additionalProperties"] = False
        return normalized
    if isinstance(schema, list):
        return [_normalize_openai_schema(item) for item in schema]
    return schema


def _coerce_openai_json_schema_format(raw: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(raw, dict):
        return None
    schema = raw.get("schema")
    if not isinstance(schema, dict):
        return None
    normalized_schema = _normalize_openai_schema(schema)
    name = str(raw.get("name") or "coordination_response").strip() or "coordination_response"
    formatted: Dict[str, Any] = {
        "type": "json_schema",
        "name": name[:120],
        "schema": normalized_schema,
    }
    strict = raw.get("strict")
    if isinstance(strict, bool):
        formatted["strict"] = strict
    return formatted


def _coerce_openai_text_format(constraints: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    json_schema = constraints.get("json_schema")
    if isinstance(json_schema, dict):
        formatted = _coerce_openai_json_schema_format(json_schema)
        if formatted:
            return formatted

    response_format = constraints.get("response_format")
    if not isinstance(response_format, dict):
        return None

    if response_format.get("type") == "json_schema":
        nested = response_format.get("json_schema")
        candidate = nested if isinstance(nested, dict) else response_format
        return _coerce_openai_json_schema_format(candidate)

    nested_schema = response_format.get("json_schema")
    if isinstance(nested_schema, dict):
        return _coerce_openai_json_schema_format(nested_schema)
    return None


def _coerce_openai_tools(constraints: Dict[str, Any]) -> List[Dict[str, Any]]:
    tools: List[Dict[str, Any]] = []

    raw_tools = constraints.get("tools")
    if isinstance(raw_tools, list):
        for item in raw_tools:
            if isinstance(item, dict) and isinstance(item.get("type"), str):
                tools.append(dict(item))

    raw_functions = constraints.get("functions")
    if isinstance(raw_functions, list):
        for item in raw_functions:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            parameters = item.get("parameters")
            if not isinstance(parameters, dict):
                parameters = {"type": "object", "properties": {}, "additionalProperties": False}
            else:
                parameters = _normalize_openai_schema(parameters)
            function_tool: Dict[str, Any] = {
                "type": "function",
                "name": name[:120],
                "parameters": parameters,
            }
            description = item.get("description")
            if isinstance(description, str) and description.strip():
                function_tool["description"] = description.strip()[:500]
            strict = item.get("strict")
            if isinstance(strict, bool):
                function_tool["strict"] = strict
            tools.append(function_tool)

    deduped: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for tool in tools:
        try:
            key = json.dumps(tool, sort_keys=True, default=str)
        except Exception:
            key = str(tool)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(tool)
    return deduped


def _extract_openai_text_response(response_payload: Dict[str, Any]) -> str:
    top_level_text = response_payload.get("output_text")
    if isinstance(top_level_text, str) and top_level_text.strip():
        return top_level_text.strip()[:2000]

    chunks: List[str] = []
    output = response_payload.get("output")
    if isinstance(output, list):
        for item in output:
            if not isinstance(item, dict):
                continue
            content = item.get("content")
            if not isinstance(content, list):
                continue
            for block in content:
                if not isinstance(block, dict):
                    continue
                block_type = str(block.get("type") or "").strip().lower()
                if block_type not in {"output_text", "text"}:
                    continue
                text = block.get("text")
                if isinstance(text, str) and text.strip():
                    chunks.append(text.strip())
    if chunks:
        return "\n".join(chunks)[:2000]

    fallback = str(response_payload.get("summary") or response_payload.get("status") or "").strip()
    return fallback[:2000]


def _build_bedrock_dispatch_prompt(prompt: str, project_id: str) -> Tuple[str, Dict[str, Any]]:
    base_prompt, governance_context = _build_managed_session_prompt(prompt, project_id)
    instructions = _read_mcp_resource_text(BEDROCK_AGENT_INSTRUCTIONS_URI).strip()
    if not instructions:
        context = dict(governance_context)
        context["bedrock_instructions_loaded"] = False
        return base_prompt, context

    context = dict(governance_context)
    included = list(context.get("included_uris") or [])
    if BEDROCK_AGENT_INSTRUCTIONS_URI not in included:
        included.append(BEDROCK_AGENT_INSTRUCTIONS_URI)
    context["included_uris"] = included
    context["loaded"] = True
    context["source"] = str(context.get("source") or "mcp_resources")
    context["bedrock_instructions_loaded"] = True
    section = f"### {BEDROCK_AGENT_INSTRUCTIONS_URI}\n{instructions}"
    if section in base_prompt:
        return base_prompt, context
    merged = f"{base_prompt}\n\nBedrock agent policy context:\n{section}" if base_prompt else section

    # PPR context enrichment for dispatches (ENC-TSK-966)
    # Append component registry and code map context when project_id is available
    if project_id:
        try:
            component_context = _build_dispatch_component_context(project_id)
            if component_context:
                merged = f"{merged}\n\nComponent context:\n{component_context}"
                context["component_context_loaded"] = True
        except Exception as exc:
            logger.warning("[DISPATCH_CONTEXT] Component context assembly failed: %s", exc)
            context["component_context_loaded"] = False

    return merged, context


def _build_dispatch_component_context(project_id: str) -> str:
    """Build component registry context for Bedrock dispatch prompts (ENC-TSK-966).

    Fetches active components for the project and formats source paths
    for inclusion in the agent's context. Token-budgeted to ~2000 chars.
    """
    try:
        ddb = _get_ddb()
        components_table = os.environ.get("COMPONENTS_TABLE", "component-registry")
        resp = ddb.query(
            TableName=components_table,
            IndexName="project-name-index",
            KeyConditionExpression="project_id = :pid",
            FilterExpression="#st = :active",
            ExpressionAttributeNames={"#st": "status"},
            ExpressionAttributeValues={
                ":pid": {"S": project_id},
                ":active": {"S": "active"},
            },
            Limit=20,
        )
        items = resp.get("Items", [])
        if not items:
            return ""

        lines = [f"Project {project_id} components:"]
        for item in items:
            comp_id = (item.get("component_id") or {}).get("S", "")
            category = (item.get("category") or {}).get("S", "")
            source_paths = item.get("source_paths")
            primary = ""
            if source_paths and "M" in source_paths:
                sp_map = source_paths["M"]
                primary = (sp_map.get("primary") or {}).get("S", "")
            line = f"  - {comp_id} ({category})"
            if primary:
                line += f": {primary}"
            lines.append(line)

        result = "\n".join(lines)
        return result[:2000]
    except Exception:
        return ""


def _decode_bedrock_chunk_text(raw: Any) -> str:
    if isinstance(raw, (bytes, bytearray)):
        return raw.decode("utf-8", errors="replace")
    if isinstance(raw, str):
        return raw
    return ""


def _dispatch_bedrock_api(request: Dict[str, Any], prompt: Optional[str], dispatch_id: str) -> Dict[str, Any]:
    provider_session = request.get("provider_session") or {}
    bedrock_config = provider_session.get("bedrock_config") if isinstance(provider_session, dict) else {}
    if not isinstance(bedrock_config, dict):
        bedrock_config = {}

    agent_id = str(
        bedrock_config.get("agent_id")
        or bedrock_config.get("agentId")
        or BEDROCK_AGENT_ID
    ).strip()
    agent_alias_id = str(
        bedrock_config.get("agent_alias_id")
        or bedrock_config.get("agentAliasId")
        or BEDROCK_AGENT_ALIAS_ID
    ).strip()
    if not agent_id or not agent_alias_id:
        raise RuntimeError("Bedrock agent dispatch requires agent_id and agent_alias_id configuration")

    resolved_prompt = str(prompt or "").strip() or _default_dispatch_prompt(request)
    if not resolved_prompt:
        raise RuntimeError("Missing prompt for bedrock_agent dispatch")

    resolved_prompt, governance_context = _build_bedrock_dispatch_prompt(
        resolved_prompt,
        str(request.get("project_id") or ""),
    )

    session_id = str(
        provider_session.get("session_id")
        or provider_session.get("thread_id")
        or f"{request.get('request_id')}-{dispatch_id}"
    ).strip()
    if not session_id:
        session_id = f"bedrock-{uuid.uuid4().hex[:24]}"

    invoke_payload: Dict[str, Any] = {
        "agentId": agent_id,
        "agentAliasId": agent_alias_id,
        "sessionId": session_id[:100],
        "inputText": resolved_prompt,
    }
    if BEDROCK_AGENT_ENABLE_TRACE or bool(bedrock_config.get("enable_trace")):
        invoke_payload["enableTrace"] = True

    started_at = _now_z()
    started = time.perf_counter()
    try:
        response = _get_bedrock_agent_runtime().invoke_agent(**invoke_payload)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "ClientError")
        _emit_structured_observability(
            component="coordination_api",
            event="dispatch_bedrock_api",
            request_id=str(request.get("request_id") or ""),
            dispatch_id=dispatch_id,
            tool_name="bedrock-agent-runtime.invoke_agent",
            latency_ms=int((time.perf_counter() - started) * 1000),
            error_code=code,
            extra={"execution_mode": "bedrock_agent"},
        )
        raise RuntimeError(f"Bedrock invoke_agent failed ({code})") from exc
    except BotoCoreError as exc:
        _emit_structured_observability(
            component="coordination_api",
            event="dispatch_bedrock_api",
            request_id=str(request.get("request_id") or ""),
            dispatch_id=dispatch_id,
            tool_name="bedrock-agent-runtime.invoke_agent",
            latency_ms=int((time.perf_counter() - started) * 1000),
            error_code=exc.__class__.__name__,
            extra={"execution_mode": "bedrock_agent"},
        )
        raise RuntimeError(f"Bedrock invoke_agent failed ({exc.__class__.__name__})") from exc

    chunks: List[str] = []
    trace_count = 0
    completion_stream = response.get("completion")
    if completion_stream is not None:
        for event in completion_stream:
            if not isinstance(event, dict):
                continue
            chunk = event.get("chunk")
            if isinstance(chunk, dict):
                text = _decode_bedrock_chunk_text(chunk.get("bytes"))
                if text.strip():
                    chunks.append(text.strip())
            if isinstance(event.get("trace"), dict):
                trace_count += 1

    summary = "\n".join(part for part in chunks if part).strip()
    if not summary:
        summary = "Bedrock agent dispatch completed"

    completed_at = _now_z()
    request_id_header = str((response.get("ResponseMetadata") or {}).get("RequestId") or "")
    execution_id = request_id_header or f"bedrock-{uuid.uuid4().hex[:16]}"
    provider_result: Dict[str, Any] = {
        "provider": "aws_bedrock_agent",
        "session_id": session_id,
        "thread_id": session_id,
        "provider_session_id": execution_id,
        "agent_id": agent_id,
        "agent_alias_id": agent_alias_id,
        "response_status": "completed",
        "summary": summary[:2000],
        "request_id": request_id_header,
        "trace_count": trace_count,
        "completed_at": completed_at,
        "governance_context": {
            "loaded": bool(governance_context.get("loaded")),
            "source": str(governance_context.get("source") or "prompt_bootstrap_only"),
            "resource_count": len(governance_context.get("included_uris") or []),
            "truncated": bool(governance_context.get("truncated")),
            "resources": list(governance_context.get("included_uris") or []),
            "bedrock_instructions_loaded": bool(governance_context.get("bedrock_instructions_loaded")),
        },
    }

    _emit_structured_observability(
        component="coordination_api",
        event="dispatch_bedrock_api",
        request_id=str(request.get("request_id") or ""),
        dispatch_id=dispatch_id,
        tool_name="bedrock-agent-runtime.invoke_agent",
        latency_ms=int((time.perf_counter() - started) * 1000),
        error_code="",
        extra={
            "execution_mode": "bedrock_agent",
            "request_id_header": request_id_header,
            "trace_count": trace_count,
            "governance_loaded": bool(governance_context.get("loaded")),
            "governance_resource_count": len(governance_context.get("included_uris") or []),
        },
    )

    # Record DISPATCHES typed edge (ENC-TSK-960)
    _record_dispatch_edge(
        request_id=str(request.get("request_id") or ""),
        dispatch_id=dispatch_id,
        provider="aws_bedrock_agent",
        model_id=agent_id,
        project_id=str(request.get("project_id") or ""),
    )

    return {
        "dispatch_id": dispatch_id,
        "execution_id": execution_id,
        "execution_mode": "bedrock_agent",
        "provider": "aws_bedrock_agent",
        "transport": "bedrock_agent_runtime",
        "api_endpoint": f"bedrock-agent-runtime:{BEDROCK_AGENT_RUNTIME_REGION}",
        "project_id": request.get("project_id"),
        "coordination_request_id": request.get("request_id"),
        "provider_secret_refs": [],
        "sent_at": started_at,
        "completed_at": completed_at,
        "status": "succeeded",
        "provider_result": provider_result,
    }


def _record_dispatch_edge(
    request_id: str,
    dispatch_id: str,
    provider: str,
    model_id: str,
    project_id: str,
) -> None:
    """Record a DISPATCHES typed relationship edge (ENC-TSK-960).

    Creates a governed relationship between the coordination request and the
    dispatched work, using the ENC-FTR-049 typed edge infrastructure.
    Best-effort — failures are logged but do not block dispatch.
    """
    if not request_id or not dispatch_id:
        return
    try:
        ddb = _get_ddb()
        now = _now_z()
        edge_id = f"rel#{request_id}#dispatches#{dispatch_id}"
        item = {
            "project_id": {"S": project_id or "enceladus"},
            "record_id": {"S": edge_id},
            "record_type": {"S": "relationship"},
            "relationship_type": {"S": "dispatches"},
            "source_id": {"S": request_id},
            "target_id": {"S": dispatch_id},
            "properties": {"M": {
                "provider": {"S": provider},
                "model_id": {"S": model_id},
                "weight": {"N": "1.0"},
                "confidence": {"N": "1.0"},
                "reason": {"S": "bedrock_dispatch"},
            }},
            "created_at": {"S": now},
            "created_by": {"S": "coordination_api"},
            "write_source": {"M": {
                "channel": {"S": "coordination_api"},
                "timestamp": {"S": now},
            }},
            "write_kind": {"S": "governed"},  # ENC-TSK-S47-0B
        }
        ddb.put_item(TableName=TRACKER_TABLE, Item=item)
        logger.info("[DISPATCH_EDGE] dispatches edge created: %s -> %s", request_id, dispatch_id)
    except Exception as exc:
        logger.warning("[DISPATCH_EDGE] Failed to record dispatches edge: %s", exc)


def _dispatch_openai_codex_api(
    request: Dict[str, Any],
    prompt: Optional[str],
    dispatch_id: str,
    execution_mode: str = "codex_app_server",
) -> Dict[str, Any]:
    provider_session = request.get("provider_session") or {}
    model = str(provider_session.get("model") or DEFAULT_OPENAI_CODEX_MODEL).strip() or DEFAULT_OPENAI_CODEX_MODEL

    resolved_prompt = str(prompt or "").strip() or _default_dispatch_prompt(request)
    if not resolved_prompt:
        raise RuntimeError(f"Missing prompt for {execution_mode} dispatch")
    resolved_prompt, governance_context = _build_managed_session_prompt(
        resolved_prompt,
        str(request.get("project_id") or ""),
    )

    constraints = request.get("constraints")
    if not isinstance(constraints, dict):
        constraints = {}

    request_body: Dict[str, Any] = {
        "model": model,
        "input": resolved_prompt,
    }

    max_output_tokens = _coerce_openai_max_output_tokens(
        constraints.get("max_output_tokens", constraints.get("max_tokens"))
    )
    if max_output_tokens is not None:
        request_body["max_output_tokens"] = max_output_tokens

    text_format = _coerce_openai_text_format(constraints)
    if text_format:
        request_body["text"] = {"format": text_format}

    tools = _coerce_openai_tools(constraints)
    if tools:
        request_body["tools"] = tools

    tool_choice = constraints.get("tool_choice")
    if isinstance(tool_choice, (str, dict)):
        request_body["tool_choice"] = tool_choice

    parallel_tool_calls = constraints.get("parallel_tool_calls")
    if isinstance(parallel_tool_calls, bool):
        request_body["parallel_tool_calls"] = parallel_tool_calls

    conversation = (
        provider_session.get("conversation_id")
        or provider_session.get("thread_id")
        or provider_session.get("session_id")
    )
    if isinstance(conversation, str) and conversation.strip():
        request_body["conversation"] = conversation.strip()

    previous_response_id = (
        provider_session.get("provider_session_id")
        or provider_session.get("previous_response_id")
        or provider_session.get("fork_from_session_id")
        or provider_session.get("fork_from_thread_id")
    )
    if isinstance(previous_response_id, str) and previous_response_id.strip():
        request_body["previous_response_id"] = previous_response_id.strip()

    metadata: Dict[str, str] = {}
    for key, value in (
        ("coordination_request_id", request.get("request_id")),
        ("dispatch_id", dispatch_id),
        ("project_id", request.get("project_id")),
    ):
        if value not in (None, ""):
            metadata[key] = str(value)[:240]
    if governance_context.get("loaded"):
        metadata["governance_source"] = str(governance_context.get("source") or "mcp_resources")[:64]
        metadata["governance_resources"] = str(len(governance_context.get("included_uris") or []))
        metadata["governance_truncated"] = "true" if governance_context.get("truncated") else "false"
    if metadata:
        request_body["metadata"] = metadata

    api_key = _fetch_provider_api_key("openai", OPENAI_API_KEY_SECRET_ID)
    endpoint = f"{OPENAI_API_BASE_URL.rstrip('/')}/v1/responses"
    request_json = json.dumps(request_body).encode("utf-8")
    started_at = _now_z()
    started = time.perf_counter()
    headers = {
        "Authorization": f"Bearer {api_key}",
        "content-type": "application/json",
    }
    if OPENAI_API_ORGANIZATION:
        headers["OpenAI-Organization"] = OPENAI_API_ORGANIZATION
    if OPENAI_API_PROJECT:
        headers["OpenAI-Project"] = OPENAI_API_PROJECT

    req = urllib.request.Request(
        url=endpoint,
        method="POST",
        data=request_json,
        headers=headers,
    )
    context = ssl.create_default_context(cafile=_CERT_BUNDLE) if _CERT_BUNDLE else None
    try:
        with urllib.request.urlopen(req, timeout=OPENAI_API_TIMEOUT_SECONDS, context=context) as resp:
            status = int(getattr(resp, "status", 0) or 0)
            raw_body = resp.read().decode("utf-8", errors="replace")
            response_headers = dict(resp.headers.items())
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        message = body[:400] if body else str(exc)
        _emit_structured_observability(
            component="coordination_api",
            event="dispatch_openai_codex_api",
            request_id=str(request.get("request_id") or ""),
            dispatch_id=dispatch_id,
            tool_name="openai.responses.create",
            latency_ms=int((time.perf_counter() - started) * 1000),
            error_code=f"http_{exc.code}",
            extra={"execution_mode": execution_mode},
        )
        raise RuntimeError(f"OpenAI Responses request failed (http_{exc.code}): {message}") from exc
    except urllib.error.URLError as exc:
        _emit_structured_observability(
            component="coordination_api",
            event="dispatch_openai_codex_api",
            request_id=str(request.get("request_id") or ""),
            dispatch_id=dispatch_id,
            tool_name="openai.responses.create",
            latency_ms=int((time.perf_counter() - started) * 1000),
            error_code="url_error",
            extra={"execution_mode": execution_mode, "reason": str(exc.reason)},
        )
        raise RuntimeError(f"OpenAI Responses request failed: {exc.reason}") from exc

    if status < 200 or status >= 300:
        raise RuntimeError(f"OpenAI Responses request returned http_{status}")

    try:
        payload = json.loads(raw_body)
    except json.JSONDecodeError as exc:
        raise RuntimeError("OpenAI Responses payload was not valid JSON") from exc
    if not isinstance(payload, dict):
        raise RuntimeError("OpenAI Responses payload is not an object")
    if isinstance(payload.get("error"), dict):
        error_type = str(payload["error"].get("type") or "unknown")
        error_message = str(payload["error"].get("message") or "Unknown OpenAI error")
        raise RuntimeError(f"OpenAI Responses API error ({error_type}): {error_message}")

    response_status = str(payload.get("status") or "completed").strip().lower()
    terminal_state = "succeeded"
    if response_status in {"cancelled", "canceled"}:
        terminal_state = "cancelled"
    elif response_status not in {"completed", "succeeded"}:
        terminal_state = "failed"

    summary = _extract_openai_text_response(payload)
    if not summary:
        summary = (
            "OpenAI Responses request completed"
            if terminal_state == "succeeded"
            else f"OpenAI Responses request {response_status or 'failed'}"
        )

    completed_at = _now_z()
    execution_id = str(payload.get("id") or f"resp-{uuid.uuid4().hex[:16]}")
    conversation_id = str(payload.get("conversation") or request_body.get("conversation") or "")
    request_id_header = str(
        response_headers.get("x-request-id")
        or response_headers.get("request-id")
        or response_headers.get("openai-request-id")
        or ""
    )
    provider_result: Dict[str, Any] = {
        "provider": "openai_codex",
        "session_id": conversation_id or execution_id,
        "thread_id": conversation_id or execution_id,
        "provider_session_id": execution_id,
        "previous_response_id": request_body.get("previous_response_id"),
        "fork_from_session_id": provider_session.get("fork_from_session_id")
        or provider_session.get("fork_from_thread_id"),
        "model": str(payload.get("model") or model),
        "response_status": response_status,
        "usage": payload.get("usage") if isinstance(payload.get("usage"), dict) else {},
        "summary": summary[:2000],
        "request_id": request_id_header,
        "completed_at": completed_at,
    }
    if isinstance(payload.get("incomplete_details"), dict):
        provider_result["incomplete_details"] = payload.get("incomplete_details")
    if text_format:
        provider_result["requested_text_format"] = text_format
    if tools:
        provider_result["requested_tools"] = [tool.get("name") or tool.get("type") for tool in tools]
    provider_result["governance_context"] = {
        "loaded": bool(governance_context.get("loaded")),
        "source": str(governance_context.get("source") or "prompt_bootstrap_only"),
        "resource_count": len(governance_context.get("included_uris") or []),
        "truncated": bool(governance_context.get("truncated")),
        "resources": list(governance_context.get("included_uris") or []),
    }

    _emit_structured_observability(
        component="coordination_api",
        event="dispatch_openai_codex_api",
        request_id=str(request.get("request_id") or ""),
        dispatch_id=dispatch_id,
            tool_name="openai.responses.create",
            latency_ms=int((time.perf_counter() - started) * 1000),
            error_code="",
        extra={
            "execution_mode": execution_mode,
            "model": provider_result["model"],
            "response_status": response_status,
            "request_id_header": request_id_header,
            "response_id": execution_id,
            "governance_loaded": bool(governance_context.get("loaded")),
            "governance_resource_count": len(governance_context.get("included_uris") or []),
        },
    )
    prompt_submitted = _prepend_managed_session_bootstrap(
        str(prompt or ""),
        str(request.get("project_id") or ""),
    )
    return {
        "dispatch_id": dispatch_id,
        "execution_id": execution_id,
        "execution_mode": execution_mode,
        "provider": "openai_codex",
        "transport": "openai_responses_api",
        "api_endpoint": endpoint,
        "project_id": request.get("project_id"),
        "coordination_request_id": request.get("request_id"),
        "provider_secret_refs": [OPENAI_API_KEY_SECRET_ID] if OPENAI_API_KEY_SECRET_ID else [],
        "sent_at": started_at,
        "completed_at": completed_at,
        "status": terminal_state,
        "provider_result": provider_result,
    }


def _extract_claude_text_response(message_payload: Dict[str, Any]) -> str:
    content = message_payload.get("content")
    chunks: List[str] = []
    thinking_chunks: List[str] = []
    if isinstance(content, list):
        for item in content:
            if not isinstance(item, dict):
                continue
            if item.get("type") == "thinking":
                thinking = item.get("thinking")
                if isinstance(thinking, str) and thinking.strip():
                    thinking_chunks.append(thinking.strip())
            elif item.get("type") == "text":
                text = item.get("text")
                if isinstance(text, str) and text.strip():
                    chunks.append(text.strip())
    if chunks:
        return "\n".join(chunks)[:2000]
    fallback = str(message_payload.get("output_text") or message_payload.get("summary") or "").strip()
    return fallback[:2000]


def _extract_claude_thinking_response(message_payload: Dict[str, Any]) -> str:
    """Extract thinking content blocks from Claude response."""
    content = message_payload.get("content")
    thinking_chunks: List[str] = []
    if isinstance(content, list):
        for item in content:
            if not isinstance(item, dict):
                continue
            if item.get("type") == "thinking":
                thinking = item.get("thinking")
                if isinstance(thinking, str) and thinking.strip():
                    thinking_chunks.append(thinking.strip())
    return "\n".join(thinking_chunks)[:5000] if thinking_chunks else ""


def _coerce_claude_max_tokens(raw: Any) -> int:
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return CLAUDE_API_MAX_TOKENS_DEFAULT
    return min(max(value, CLAUDE_API_MAX_TOKENS_MIN), CLAUDE_API_MAX_TOKENS_MAX)


def _resolve_claude_model(provider_session: Dict[str, Any]) -> str:
    """Resolve Claude model using task_complexity routing or explicit model override."""
    explicit_model = str(provider_session.get("model") or "").strip()
    if explicit_model:
        return explicit_model
    task_complexity = str(provider_session.get("task_complexity") or "standard").strip().lower()
    return _CLAUDE_MODEL_ROUTING.get(task_complexity, DEFAULT_CLAUDE_AGENT_MODEL)


def _build_claude_thinking_param(provider_session: Dict[str, Any], model: str) -> Optional[Dict[str, Any]]:
    """Build the thinking parameter based on provider_session and model capabilities."""
    thinking_config = provider_session.get("thinking")
    if thinking_config is None or thinking_config is False:
        return None
    if model in _CLAUDE_ADAPTIVE_THINKING_MODELS:
        return {"type": "adaptive"}
    if isinstance(thinking_config, dict):
        budget = int(thinking_config.get("budget_tokens", CLAUDE_THINKING_BUDGET_DEFAULT))
        budget = min(max(budget, CLAUDE_THINKING_BUDGET_MIN), CLAUDE_THINKING_BUDGET_MAX)
        return {"type": "enabled", "budget_tokens": budget}
    return {"type": "enabled", "budget_tokens": CLAUDE_THINKING_BUDGET_DEFAULT}


def _calculate_claude_cost(usage: Dict[str, Any], model: str) -> Dict[str, Any]:
    """Calculate estimated cost from usage breakdown and model pricing."""
    pricing = _CLAUDE_PRICING.get(model, _CLAUDE_DEFAULT_PRICING)
    input_tokens = int(usage.get("input_tokens") or 0)
    output_tokens = int(usage.get("output_tokens") or 0)
    cache_creation = int(usage.get("cache_creation_input_tokens") or 0)
    cache_read = int(usage.get("cache_read_input_tokens") or 0)
    cache_ttl = CLAUDE_PROMPT_CACHE_TTL
    cache_write_key = "cache_write_1h" if cache_ttl == "1h" else "cache_write_5m"

    input_cost = (input_tokens / 1_000_000) * pricing["input"]
    output_cost = (output_tokens / 1_000_000) * pricing["output"]
    cache_write_cost = (cache_creation / 1_000_000) * pricing[cache_write_key]
    cache_read_cost = (cache_read / 1_000_000) * pricing["cache_read"]
    total = input_cost + output_cost + cache_write_cost + cache_read_cost

    return {
        "model": model,
        "input_cost_usd": round(input_cost, 6),
        "output_cost_usd": round(output_cost, 6),
        "cache_write_cost_usd": round(cache_write_cost, 6),
        "cache_read_cost_usd": round(cache_read_cost, 6),
        "total_cost_usd": round(total, 6),
        "cache_hit_ratio": round(cache_read / max(cache_read + input_tokens + cache_creation, 1), 4),
    }


def _count_claude_tokens(
    api_key: str,
    model: str,
    messages: list,
    system: Optional[list] = None,
) -> Optional[int]:
    """Pre-flight token count using Anthropic's free /v1/messages/count_tokens endpoint."""
    endpoint = f"{ANTHROPIC_API_BASE_URL.rstrip('/')}/v1/messages/count_tokens"
    body: Dict[str, Any] = {"model": model, "messages": messages}
    if system:
        body["system"] = system
    req_data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url=endpoint,
        method="POST",
        data=req_data,
        headers={
            "x-api-key": api_key,
            "anthropic-version": ANTHROPIC_API_VERSION,
            "content-type": "application/json",
        },
    )
    ctx = ssl.create_default_context(cafile=_CERT_BUNDLE) if _CERT_BUNDLE else None
    try:
        with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
            return int(payload.get("input_tokens") or 0)
    except Exception as exc:
        logger.warning("[WARNING] Token counting failed (non-blocking): %s", exc)
        return None


def _parse_sse_stream(resp) -> Dict[str, Any]:
    """Parse Anthropic SSE stream into a complete message payload."""
    message: Dict[str, Any] = {}
    content_blocks: List[Dict[str, Any]] = []
    current_block: Optional[Dict[str, Any]] = None
    current_text = ""
    current_thinking = ""
    current_signature = ""

    for raw_line in resp:
        line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
        if not line or line.startswith(":"):
            continue
        if line.startswith("event: "):
            event_type = line[7:].strip()
            continue
        if line.startswith("data: "):
            data_str = line[6:]
            try:
                data = json.loads(data_str)
            except json.JSONDecodeError:
                continue

            evt = data.get("type", event_type if "event_type" in dir() else "")
            if evt == "message_start":
                message = data.get("message", {})
                content_blocks = []
            elif evt == "content_block_start":
                block = data.get("content_block", {})
                current_block = block
                current_text = ""
                current_thinking = ""
                current_signature = ""
            elif evt == "content_block_delta":
                delta = data.get("delta", {})
                delta_type = delta.get("type", "")
                if delta_type == "text_delta":
                    current_text += delta.get("text", "")
                elif delta_type == "thinking_delta":
                    current_thinking += delta.get("thinking", "")
                elif delta_type == "signature_delta":
                    current_signature += delta.get("signature", "")
            elif evt == "content_block_stop":
                if current_block:
                    block_type = current_block.get("type", "text")
                    if block_type == "text":
                        content_blocks.append({"type": "text", "text": current_text})
                    elif block_type == "thinking":
                        entry: Dict[str, Any] = {"type": "thinking", "thinking": current_thinking}
                        if current_signature:
                            entry["signature"] = current_signature
                        content_blocks.append(entry)
                    else:
                        content_blocks.append({**current_block, "text": current_text})
                current_block = None
            elif evt == "message_delta":
                delta = data.get("delta", {})
                if "stop_reason" in delta:
                    message["stop_reason"] = delta["stop_reason"]
                usage_delta = data.get("usage", {})
                if usage_delta:
                    existing = message.get("usage", {})
                    existing.update(usage_delta)
                    message["usage"] = existing
            elif evt == "message_stop":
                break

    message["content"] = content_blocks
    return message


def _get_claude_deferred_tool_loading_capabilities() -> Dict[str, Any]:
    """Expose ENC-TSK-G15 defer_loading + BM25 policy for coordination capabilities."""
    try:
        from mcp_integration import _get_defer_loading_policy_summary

        return _get_defer_loading_policy_summary(
            deferred_tool_count=len(_ENCELADUS_ALLOWED_RAW_TOOLS),
        )
    except Exception as exc:
        logger.warning("deferred_tool_loading capabilities unavailable: %s", exc)
        return {"supported": False, "error": str(exc)}


def _maybe_attach_deferred_tool_loading(
    provider_session: Dict[str, Any],
    request_body: Dict[str, Any],
    request_headers: Dict[str, str],
) -> bool:
    """Attach BM25 tool search + mcp_toolset when provider_session requests defer_loading.

    Returns True when toolset cache_control was attached.
    """
    if not provider_session.get("deferred_tool_loading"):
        return False
    try:
        from mcp_integration import _load_tool_defer_loading_module

        policy = _load_tool_defer_loading_module()
        mcp_server_name = str(
            provider_session.get("mcp_server_name") or policy.DEFAULT_MCP_SERVER_NAME
        ).strip()
        eager_tools = provider_session.get("eager_load_tools")
        tools = policy.build_anthropic_deferred_tools_array(
            mcp_server_name=mcp_server_name,
            eager_tools=eager_tools if isinstance(eager_tools, list) else None,
        )
        request_body["tools"] = tools
        request_headers["anthropic-beta"] = policy.anthropic_beta_headers()
        return bool(
            tools and isinstance(tools[-1], dict) and tools[-1].get("cache_control")
        )
    except Exception as exc:
        logger.warning("deferred_tool_loading attach failed: %s", exc)
        return False


def _append_anthropic_beta(request_headers: Dict[str, str], *beta_values: str) -> None:
    """Append beta flag(s) to the comma-separated ``anthropic-beta`` header.

    Anthropic's beta header is a comma-joined list. This MUST NOT overwrite any
    value another feature (e.g. _maybe_attach_deferred_tool_loading) already set
    — it appends new flags, de-duplicated, preserving prior order. Composable
    regardless of the order in which the two attach helpers run.
    """
    existing = str(request_headers.get("anthropic-beta", "") or "")
    ordered: List[str] = []
    seen = set()
    for value in list(part.strip() for part in existing.split(",")) + list(beta_values):
        if value and value not in seen:
            seen.add(value)
            ordered.append(value)
    if ordered:
        request_headers["anthropic-beta"] = ",".join(ordered)


def _build_claude_context_management_config() -> Dict[str, Any]:
    """Build the ``context_management`` request-body block for coordination loops.

    Wires a ``clear_tool_uses_20250919`` edit: trigger eviction at 100k input
    tokens, keep the last 5 tool-use records, and exclude the memory tool so the
    agent never loses its own memory writes/reads.

    NOTE (verify against current Anthropic context-management docs before ship):
    the field used to exempt a tool from clearing is assumed to be
    ``exclude_tools`` (a list of tool_name strings). If Anthropic's current API
    uses a different field name, only this key needs to change. Flagged in the
    ENC-TSK-G17 report.
    """
    return {
        "edits": [
            {
                "type": _CLAUDE_CLEAR_TOOL_USES_EDIT_TYPE,
                "trigger": {
                    "type": "input_tokens",
                    "value": _CLAUDE_CONTEXT_MANAGEMENT_TRIGGER_INPUT_TOKENS,
                },
                "keep": {
                    "type": "tool_uses",
                    "value": _CLAUDE_CONTEXT_MANAGEMENT_KEEP_TOOL_USES,
                },
                # Exempt the memory tool from eviction (G61).
                "exclude_tools": [_CLAUDE_MEMORY_TOOL_NAME],
            }
        ]
    }


def _maybe_attach_context_management(
    provider_session: Dict[str, Any],
    request_body: Dict[str, Any],
    request_headers: Dict[str, str],
    model: str,
    thinking_param: Optional[Dict[str, Any]],
) -> bool:
    """Attach context-management beta (clear_tool_uses + memory tool) when enabled.

    Gated behind ``provider_session["context_management_enabled"]`` — the caller
    sets this for sessions expected to exceed ~20 tool calls (ENC-TSK-G17 AC).
    Composes with _maybe_attach_deferred_tool_loading: appends the beta header
    (never overwrites) and appends the memory tool (never clobbers an existing
    tools array). Returns True when the context_management block was attached.
    """
    if not provider_session.get("context_management_enabled"):
        return False
    try:
        context_management = _build_claude_context_management_config()

        # G62 companion: clear_thinking is only valid/useful when the resolved
        # model is an Opus model AND extended/adaptive thinking is active for
        # this call. Reuse the existing thinking detection (thinking_param) —
        # it is non-None exactly when thinking was constructed for this request.
        if thinking_param and "opus" in str(model).lower():
            context_management["edits"].append(
                {"type": _CLAUDE_CLEAR_THINKING_EDIT_TYPE}
            )

        request_body["context_management"] = context_management

        # Add the memory tool (G61) to the tools array, appending so we compose
        # with the deferred-tool-loading toolset rather than overwriting it.
        memory_tool = {
            "type": _CLAUDE_MEMORY_TOOL_TYPE,
            "name": _CLAUDE_MEMORY_TOOL_NAME,
        }
        tools = request_body.get("tools")
        if not isinstance(tools, list):
            tools = []
        if not any(
            isinstance(t, dict) and t.get("type") == _CLAUDE_MEMORY_TOOL_TYPE
            for t in tools
        ):
            tools.append(memory_tool)
        request_body["tools"] = tools

        _append_anthropic_beta(request_headers, CLAUDE_CONTEXT_MANAGEMENT_BETA)
        return True
    except Exception as exc:
        logger.warning("context_management attach failed: %s", exc)
        return False


def _merge_claude_usage(base: Dict[str, Any], extra: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(base or {})
    for key, value in (extra or {}).items():
        if isinstance(value, (int, float)):
            merged[key] = int(merged.get(key) or 0) + int(value)
        else:
            merged[key] = value
    return merged


def _post_claude_messages_request(
    *,
    api_key: str,
    endpoint: str,
    request_body: Dict[str, Any],
    anthropic_headers: Dict[str, str],
    timeout: int,
) -> Tuple[Dict[str, Any], Dict[str, str]]:
    request_json = json.dumps(request_body).encode("utf-8")
    req = urllib.request.Request(
        url=endpoint,
        method="POST",
        data=request_json,
        headers=anthropic_headers,
    )
    context = ssl.create_default_context(cafile=_CERT_BUNDLE) if _CERT_BUNDLE else None
    with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
        status = int(getattr(resp, "status", 0) or 0)
        response_headers = dict(resp.headers.items())
        raw_body = resp.read().decode("utf-8", errors="replace")
    if status < 200 or status >= 300:
        raise RuntimeError(f"Claude API request returned http_{status}")
    payload = json.loads(raw_body)
    if not isinstance(payload, dict):
        raise RuntimeError("Claude API response payload is not an object")
    if isinstance(payload.get("error"), dict):
        error_type = str(payload["error"].get("type") or "unknown")
        error_message = str(payload["error"].get("message") or "Unknown Claude API error")
        raise RuntimeError(f"Claude API error ({error_type}): {error_message}")
    return payload, response_headers


def _run_claude_memory_tool_loop(
    *,
    api_key: str,
    endpoint: str,
    anthropic_headers: Dict[str, str],
    request_body: Dict[str, Any],
    initial_payload: Dict[str, Any],
    project_id: str,
    memory_scope_id: str,
    governance_hash: str,
    task_id: str,
    timeout: int,
) -> Tuple[Dict[str, Any], Dict[str, Any], int]:
    """Execute memory_20250818 tool_use blocks until Claude returns a terminal turn."""
    from agent_session_memory import (
        S3MemoryToolHandler,
        build_memory_tool_results,
        extract_memory_tool_uses,
        memory_s3_root_key,
        seed_enceladus_memory_file,
    )

    handler = S3MemoryToolHandler(
        _get_s3(),
        bucket=S3_BUCKET,
        root_key=memory_s3_root_key(
            COORDINATION_AGENT_MEMORY_PREFIX,
            project_id,
            memory_scope_id,
        ),
    )
    seed_enceladus_memory_file(
        handler,
        governance_hash=governance_hash,
        task_id=task_id,
    )

    payload = dict(initial_payload)
    usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}
    messages = list(request_body.get("messages") or [])
    memory_iterations = 0

    while memory_iterations < CLAUDE_MEMORY_TOOL_LOOP_MAX_ITERATIONS:
        stop_reason = str(payload.get("stop_reason") or "").strip().lower()
        if stop_reason != "tool_use":
            break
        content = payload.get("content")
        tool_uses = extract_memory_tool_uses(content)
        if not tool_uses:
            break

        messages.append({"role": "assistant", "content": content})
        messages.append(
            {
                "role": "user",
                "content": build_memory_tool_results(handler, tool_uses),
            }
        )
        loop_body = dict(request_body)
        loop_body["messages"] = messages
        payload, _headers = _post_claude_messages_request(
            api_key=api_key,
            endpoint=endpoint,
            request_body=loop_body,
            anthropic_headers=anthropic_headers,
            timeout=timeout,
        )
        usage = _merge_claude_usage(
            usage,
            payload.get("usage") if isinstance(payload.get("usage"), dict) else {},
        )
        memory_iterations += 1

    if isinstance(payload.get("usage"), dict):
        payload["usage"] = usage
    else:
        payload["usage"] = usage
    return payload, usage, memory_iterations


def _dispatch_claude_api(request: Dict[str, Any], prompt: Optional[str], dispatch_id: str) -> Dict[str, Any]:
    """Dispatch a request to the Anthropic Messages API with full feature support.

    Features (DVP-TSK-357/358/359/360/361/362/363):
    - System prompt with prompt caching (1h TTL)
    - Intelligent model routing by task_complexity
    - Extended thinking (adaptive for Opus 4.6, manual budget for others)
    - Streaming SSE support
    - Pre-flight token counting
    - Enhanced observability with token breakdown and cost attribution
    - Context-management beta for long coordination loops (ENC-TSK-G17):
      clear_tool_uses_20250919 eviction + memory_20250818 tool, gated on
      provider_session["context_management_enabled"]. Memory tool requests are
      executed against S3 via agent_session_memory.S3MemoryToolHandler.
    """
    provider_session = request.get("provider_session") or {}

    # --- Model routing (DVP-TSK-358) ---
    model = _resolve_claude_model(provider_session)
    task_complexity = str(provider_session.get("task_complexity") or "standard").strip().lower()
    model_routing_reason = (
        f"explicit_override" if provider_session.get("model")
        else f"task_complexity={task_complexity}"
    )

    permission_mode = str(provider_session.get("permission_mode") or "acceptEdits").strip() or "acceptEdits"
    interface_mode = str(
        provider_session.get("interface_mode") or _ENCELADUS_DEFAULT_INTERFACE_MODE
    ).strip().lower()
    if interface_mode not in _ENCELADUS_INTERFACE_MODES:
        interface_mode = _ENCELADUS_DEFAULT_INTERFACE_MODE
    allowed_tools = provider_session.get("allowed_tools")
    if not isinstance(allowed_tools, list) or not allowed_tools:
        if interface_mode == "code":
            allowed_tools = sorted(_ENCELADUS_CODE_MODE_TOOLS)
        else:
            allowed_tools = sorted(_ENCELADUS_ALLOWED_RAW_TOOLS)
    normalized_allowed_tools = [str(tool).strip() for tool in allowed_tools if str(tool).strip()]
    allowed_raw_tools = provider_session.get("allowed_raw_tools")
    if not isinstance(allowed_raw_tools, list) or not allowed_raw_tools:
        allowed_raw_tools = sorted(_ENCELADUS_ALLOWED_RAW_TOOLS)
    normalized_allowed_raw_tools = [
        str(tool).strip() for tool in allowed_raw_tools if str(tool).strip()
    ]

    resolved_prompt = str(prompt or "").strip() or _default_dispatch_prompt(request)
    if not resolved_prompt:
        raise RuntimeError("Missing prompt for claude_agent_sdk dispatch")
    resolved_prompt, governance_context = _build_managed_session_prompt(
        resolved_prompt,
        str(request.get("project_id") or ""),
    )

    max_tokens = _coerce_claude_max_tokens((request.get("constraints") or {}).get("max_tokens"))
    api_key = _fetch_provider_api_key("anthropic", ANTHROPIC_API_KEY_SECRET_ID)
    endpoint = f"{ANTHROPIC_API_BASE_URL.rstrip('/')}/v1/messages"

    # --- System prompt with prompt caching (DVP-TSK-357) ---
    system_prompt = provider_session.get("system_prompt")
    system_blocks = None
    if system_prompt:
        system_blocks = [
            {
                "type": "text",
                "text": system_prompt,
                "cache_control": {"type": "ephemeral", "ttl": CLAUDE_PROMPT_CACHE_TTL},
            }
        ]

    # --- Build request body ---
    request_body: Dict[str, Any] = {
        "model": model,
        "max_tokens": max_tokens,
        "messages": [{"role": "user", "content": resolved_prompt}],
    }
    if system_blocks:
        request_body["system"] = system_blocks

    # --- Extended thinking (DVP-TSK-359) ---
    thinking_param = _build_claude_thinking_param(provider_session, model)
    if thinking_param:
        request_body["thinking"] = thinking_param
        # API requires max_tokens > budget_tokens when using manual thinking
        budget = thinking_param.get("budget_tokens")
        if budget is not None and max_tokens <= budget:
            max_tokens = budget + max(budget, CLAUDE_API_MAX_TOKENS_DEFAULT)
            request_body["max_tokens"] = max_tokens

    # --- Streaming (DVP-TSK-360) ---
    use_streaming = bool(provider_session.get("stream"))
    if thinking_param and max_tokens > 21333:
        use_streaming = True
    if use_streaming:
        request_body["stream"] = True

    # --- Pre-flight token counting (DVP-TSK-361) ---
    preflight_token_count = _count_claude_tokens(
        api_key=api_key,
        model=model,
        messages=request_body["messages"],
        system=system_blocks,
    )
    context_limit = _CLAUDE_CONTEXT_LIMITS.get(model, _CLAUDE_DEFAULT_CONTEXT_LIMIT)
    if preflight_token_count is not None and preflight_token_count > context_limit:
        raise RuntimeError(
            f"Estimated input tokens ({preflight_token_count}) exceed model context "
            f"window ({context_limit}) for {model}"
        )

    request_json = json.dumps(request_body).encode("utf-8")
    started_at = _now_z()
    started = time.perf_counter()
    timeout = ANTHROPIC_API_STREAM_TIMEOUT_SECONDS if use_streaming else ANTHROPIC_API_TIMEOUT_SECONDS
    anthropic_headers = {
        "x-api-key": api_key,
        "anthropic-version": ANTHROPIC_API_VERSION,
        "content-type": "application/json",
    }
    toolset_cache_attached = _maybe_attach_deferred_tool_loading(
        provider_session, request_body, anthropic_headers
    )
    # Context-management beta runs AFTER deferred tool loading so its beta-header
    # append composes with (never overwrites) the deferred beta values, and the
    # memory tool appends to any deferred toolset (ENC-TSK-G17 / G60/G61).
    context_management_attached = _maybe_attach_context_management(
        provider_session, request_body, anthropic_headers, model, thinking_param
    )
    if "tools" in request_body or "context_management" in request_body:
        request_json = json.dumps(request_body).encode("utf-8")
    req = urllib.request.Request(
        url=endpoint,
        method="POST",
        data=request_json,
        headers=anthropic_headers,
    )
    context = ssl.create_default_context(cafile=_CERT_BUNDLE) if _CERT_BUNDLE else None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
            status = int(getattr(resp, "status", 0) or 0)
            response_headers = dict(resp.headers.items())
            if use_streaming:
                payload = _parse_sse_stream(resp)
            else:
                raw_body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        message = body[:400] if body else str(exc)
        _emit_structured_observability(
            component="coordination_api",
            event="dispatch_claude_api",
            request_id=str(request.get("request_id") or ""),
            dispatch_id=dispatch_id,
            tool_name="anthropic.messages.create",
            latency_ms=int((time.perf_counter() - started) * 1000),
            error_code=f"http_{exc.code}",
            extra={"execution_mode": "claude_agent_sdk", "model": model},
        )
        raise RuntimeError(f"Claude API request failed (http_{exc.code}): {message}") from exc
    except urllib.error.URLError as exc:
        _emit_structured_observability(
            component="coordination_api",
            event="dispatch_claude_api",
            request_id=str(request.get("request_id") or ""),
            dispatch_id=dispatch_id,
            tool_name="anthropic.messages.create",
            latency_ms=int((time.perf_counter() - started) * 1000),
            error_code="url_error",
            extra={"execution_mode": "claude_agent_sdk", "model": model, "reason": str(exc.reason)},
        )
        raise RuntimeError(f"Claude API request failed: {exc.reason}") from exc

    if not use_streaming:
        if status < 200 or status >= 300:
            raise RuntimeError(f"Claude API request returned http_{status}")
        try:
            payload = json.loads(raw_body)
        except json.JSONDecodeError as exc:
            raise RuntimeError("Claude API response was not valid JSON") from exc

    if not isinstance(payload, dict):
        raise RuntimeError("Claude API response payload is not an object")
    if isinstance(payload.get("error"), dict):
        error_type = str(payload["error"].get("type") or "unknown")
        error_message = str(payload["error"].get("message") or "Unknown Claude API error")
        raise RuntimeError(f"Claude API error ({error_type}): {error_message}")

    memory_iterations = 0
    if context_management_attached and not use_streaming:
        from agent_session_memory import memory_scope_id as _memory_scope_id

        payload, merged_usage, memory_iterations = _run_claude_memory_tool_loop(
            api_key=api_key,
            endpoint=endpoint,
            anthropic_headers=anthropic_headers,
            request_body=request_body,
            initial_payload=payload,
            project_id=str(request.get("project_id") or "enceladus"),
            memory_scope_id=_memory_scope_id(
                request_id=str(request.get("request_id") or ""),
                dispatch_id=dispatch_id,
                session_id=str(provider_session.get("session_id") or ""),
            ),
            governance_hash=str(governance_context.get("governance_hash") or ""),
            task_id=str((request.get("task_ids") or [""])[0] if isinstance(request.get("task_ids"), list) else ""),
            timeout=timeout,
        )
        if merged_usage:
            payload["usage"] = merged_usage

    summary = _extract_claude_text_response(payload)
    thinking_summary = _extract_claude_thinking_response(payload)
    completed_at = _now_z()
    execution_id = str(payload.get("id") or f"claude-msg-{uuid.uuid4().hex[:16]}")
    request_id_header = str(response_headers.get("request-id") or "")

    # --- Enhanced usage + cost attribution (DVP-TSK-363) ---
    usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}
    cost_attribution = _calculate_claude_cost(usage, model)

    # --- Parse rate limit headers for capacity monitoring ---
    rate_limits = {}
    for header_key in ("anthropic-ratelimit-requests-remaining",
                       "anthropic-ratelimit-input-tokens-remaining",
                       "anthropic-ratelimit-output-tokens-remaining"):
        val = response_headers.get(header_key)
        if val is not None:
            try:
                rate_limits[header_key.replace("anthropic-ratelimit-", "")] = int(val)
            except (TypeError, ValueError):
                pass

    provider_result = {
        "provider": "claude_agent_sdk",
        "session_id": execution_id,
        "fork_from_session_id": provider_session.get("fork_from_session_id"),
        "model": str(payload.get("model") or model),
        "permission_mode": permission_mode,
        "interface_mode": interface_mode,
        "allowed_tools": normalized_allowed_tools,
        "allowed_raw_tools": normalized_allowed_raw_tools,
        "usage": usage,
        "cost_attribution": cost_attribution,
        "stop_reason": str(payload.get("stop_reason") or ""),
        "summary": summary,
        "thinking_summary": thinking_summary if thinking_summary else None,
        "request_id": request_id_header,
        "completed_at": completed_at,
        "model_routing": {
            "task_complexity": task_complexity,
            "resolved_model": model,
            "reason": model_routing_reason,
        },
        "features_used": {
            "system_prompt": bool(system_blocks),
            "prompt_caching": bool(system_blocks),
            "cache_ttl": CLAUDE_PROMPT_CACHE_TTL if system_blocks else None,
            "toolset_caching": toolset_cache_attached,
            "toolset_cache_ttl": CLAUDE_PROMPT_CACHE_TTL if toolset_cache_attached else None,
            "extended_thinking": bool(thinking_param),
            "streaming": use_streaming,
            "preflight_token_count": preflight_token_count,
            "context_management": context_management_attached,
            "memory_tool": context_management_attached,
            "memory_s3_backend": context_management_attached,
            "memory_tool_iterations": memory_iterations,
            "memory_s3_prefix": (
                f"s3://{S3_BUCKET}/{COORDINATION_AGENT_MEMORY_PREFIX}/"
                f"{str(request.get('project_id') or 'enceladus')}/"
                if context_management_attached
                else None
            ),
        },
        "governance_context": {
            "loaded": bool(governance_context.get("loaded")),
            "source": str(governance_context.get("source") or "prompt_bootstrap_only"),
            "resource_count": len(governance_context.get("included_uris") or []),
            "truncated": bool(governance_context.get("truncated")),
            "resources": list(governance_context.get("included_uris") or []),
        },
    }
    if rate_limits:
        provider_result["rate_limits"] = rate_limits

    _emit_structured_observability(
        component="coordination_api",
        event="dispatch_claude_api",
        request_id=str(request.get("request_id") or ""),
        dispatch_id=dispatch_id,
        tool_name="anthropic.messages.create",
        latency_ms=int((time.perf_counter() - started) * 1000),
        error_code="",
        extra={
            "execution_mode": "claude_agent_sdk",
            "model": provider_result["model"],
            "stop_reason": provider_result["stop_reason"],
            "request_id_header": request_id_header,
            "task_complexity": task_complexity,
            "model_routing_reason": model_routing_reason,
            "input_tokens": usage.get("input_tokens"),
            "output_tokens": usage.get("output_tokens"),
            "cache_creation_input_tokens": usage.get("cache_creation_input_tokens"),
            "cache_read_input_tokens": usage.get("cache_read_input_tokens"),
            "total_cost_usd": cost_attribution.get("total_cost_usd"),
            "cache_hit_ratio": cost_attribution.get("cache_hit_ratio"),
            "toolset_cache_attached": toolset_cache_attached,
            "context_management_attached": context_management_attached,
            "streaming": use_streaming,
            "thinking_enabled": bool(thinking_param),
            "preflight_token_count": preflight_token_count,
            "governance_loaded": bool(governance_context.get("loaded")),
            "governance_resource_count": len(governance_context.get("included_uris") or []),
        },
    )
    return {
        "dispatch_id": dispatch_id,
        "execution_id": execution_id,
        "execution_mode": "claude_agent_sdk",
        "provider": "claude_agent_sdk",
        "transport": "anthropic_messages_api",
        "api_endpoint": endpoint,
        "project_id": request.get("project_id"),
        "coordination_request_id": request.get("request_id"),
        "provider_secret_refs": [ANTHROPIC_API_KEY_SECRET_ID] if ANTHROPIC_API_KEY_SECRET_ID else [],
        "sent_at": started_at,
        "completed_at": completed_at,
        "status": "succeeded",
        "provider_result": provider_result,
    }


_PROVIDER_ADAPTERS_WIRED = False


def _ensure_provider_adapters_wired() -> None:
    global _PROVIDER_ADAPTERS_WIRED
    if _PROVIDER_ADAPTERS_WIRED:
        return
    wire_default_provider_adapters(
        claude_dispatch=_dispatch_claude_api,
        codex_dispatch=_dispatch_openai_codex_api,
        bedrock_dispatch=_dispatch_bedrock_api,
    )
    _PROVIDER_ADAPTERS_WIRED = True


def _dispatch_claude_batch_api(
    request: Dict[str, Any],
    prompt: Optional[str],
    dispatch_id: str,
) -> Dict[str, Any]:
    """Submit a Claude Messages request via Anthropic Batch API (ENC-TSK-G19)."""
    from anthropic_batch import (
        NON_INTERACTIVE_WORKLOADS,
        submit_messages_batch,
    )

    provider_session = request.get("provider_session") or {}
    model = _resolve_claude_model(provider_session)
    task_complexity = str(provider_session.get("task_complexity") or "standard").strip().lower()
    workload_type = str(
        provider_session.get("batch_workload_type")
        or (request.get("batch_context") or {}).get("workload_type")
        or ""
    ).strip()
    if workload_type and workload_type not in NON_INTERACTIVE_WORKLOADS:
        logger.warning("Unknown batch_workload_type=%s; proceeding anyway", workload_type)

    resolved_prompt = str(prompt or "").strip() or _default_dispatch_prompt(request)
    if not resolved_prompt:
        raise RuntimeError("Missing prompt for claude_agent_sdk batch dispatch")
    resolved_prompt, governance_context = _build_managed_session_prompt(
        resolved_prompt,
        str(request.get("project_id") or ""),
    )

    max_tokens = _coerce_claude_max_tokens((request.get("constraints") or {}).get("max_tokens"))
    api_key = _fetch_provider_api_key("anthropic", ANTHROPIC_API_KEY_SECRET_ID)
    batch_endpoint = f"{ANTHROPIC_API_BASE_URL.rstrip('/')}/v1/messages/batches"

    system_prompt = provider_session.get("system_prompt")
    system_blocks = None
    if system_prompt:
        system_blocks = [
            {
                "type": "text",
                "text": system_prompt,
                "cache_control": {"type": "ephemeral", "ttl": CLAUDE_PROMPT_CACHE_TTL},
            }
        ]

    message_params: Dict[str, Any] = {
        "model": model,
        "max_tokens": max_tokens,
        "messages": [{"role": "user", "content": resolved_prompt}],
    }
    if system_blocks:
        message_params["system"] = system_blocks

    thinking_param = _build_claude_thinking_param(provider_session, model)
    if thinking_param:
        message_params["thinking"] = thinking_param
        budget = thinking_param.get("budget_tokens")
        if budget is not None and max_tokens <= budget:
            max_tokens = budget + max(budget, CLAUDE_API_MAX_TOKENS_DEFAULT)
            message_params["max_tokens"] = max_tokens

    preflight_token_count = _count_claude_tokens(
        api_key=api_key,
        model=model,
        messages=message_params["messages"],
        system=system_blocks,
    )
    context_limit = _CLAUDE_CONTEXT_LIMITS.get(model, _CLAUDE_DEFAULT_CONTEXT_LIMIT)
    if preflight_token_count is not None and preflight_token_count > context_limit:
        raise RuntimeError(
            f"Estimated input tokens ({preflight_token_count}) exceed model context "
            f"window ({context_limit}) for {model}"
        )

    anthropic_headers: Dict[str, str] = {}
    toolset_cache_attached = _maybe_attach_deferred_tool_loading(
        provider_session, message_params, anthropic_headers
    )

    started_at = _now_z()
    started = time.perf_counter()
    try:
        batch_payload = submit_messages_batch(
            api_key=api_key,
            requests=[{"custom_id": dispatch_id, "params": message_params}],
            cert_bundle=_CERT_BUNDLE,
            extra_headers=anthropic_headers or None,
        )
    except Exception as exc:
        _emit_structured_observability(
            component="coordination_api",
            event="dispatch_claude_batch_api",
            request_id=str(request.get("request_id") or ""),
            dispatch_id=dispatch_id,
            tool_name="anthropic.messages.batches.create",
            latency_ms=int((time.perf_counter() - started) * 1000),
            error_code="batch_submit_failed",
            extra={"execution_mode": "claude_agent_sdk", "model": model, "reason": str(exc)},
        )
        raise

    batch_id = str(batch_payload.get("id") or "").strip()
    processing_status = str(batch_payload.get("processing_status") or "in_progress").strip().lower()
    if not batch_id:
        raise RuntimeError("Anthropic batch API response missing batch id")

    batch_context = dict(request.get("batch_context") or {})
    batch_context.update(
        {
            "batch_eligible": True,
            "batch_id": batch_id,
            "batch_submitted_at": started_at,
            "processing_status": processing_status,
            "batch_max_timeout_hours": 24,
            "cost_savings_estimate": "50%",
            "poll_interval_seconds": 60,
            "workload_type": workload_type or None,
            "features_used": {
                "prompt_caching": bool(system_blocks),
                "cache_ttl": CLAUDE_PROMPT_CACHE_TTL if system_blocks else None,
                "toolset_caching": toolset_cache_attached,
                "toolset_cache_ttl": CLAUDE_PROMPT_CACHE_TTL if toolset_cache_attached else None,
                "preflight_token_count": preflight_token_count,
            },
        }
    )
    request["batch_context"] = batch_context

    _emit_structured_observability(
        component="coordination_api",
        event="dispatch_claude_batch_api",
        request_id=str(request.get("request_id") or ""),
        dispatch_id=dispatch_id,
        tool_name="anthropic.messages.batches.create",
        latency_ms=int((time.perf_counter() - started) * 1000),
        error_code="",
        extra={
            "execution_mode": "claude_agent_sdk",
            "model": model,
            "batch_id": batch_id,
            "processing_status": processing_status,
            "task_complexity": task_complexity,
            "workload_type": workload_type,
            "toolset_cache_attached": toolset_cache_attached,
            "preflight_token_count": preflight_token_count,
            "governance_loaded": bool(governance_context.get("loaded")),
        },
    )
    return {
        "dispatch_id": dispatch_id,
        "execution_id": batch_id,
        "execution_mode": "claude_agent_sdk",
        "provider": "claude_agent_sdk",
        "transport": "anthropic_messages_batches_api",
        "api_endpoint": batch_endpoint,
        "project_id": request.get("project_id"),
        "coordination_request_id": request.get("request_id"),
        "provider_secret_refs": [ANTHROPIC_API_KEY_SECRET_ID] if ANTHROPIC_API_KEY_SECRET_ID else [],
        "sent_at": started_at,
        "status": "running",
        "batch_context": batch_context,
    }


def _find_pending_batch_requests(limit: int = 25) -> List[Dict[str, Any]]:
    """Scan for running coordination requests awaiting Anthropic batch completion."""
    ddb = _get_ddb()
    pending: List[Dict[str, Any]] = []
    last_evaluated_key = None
    while len(pending) < limit:
        kwargs: Dict[str, Any] = {
            "TableName": COORDINATION_TABLE,
            "FilterExpression": "#s = :running AND attribute_exists(batch_context.#bid)",
            "ExpressionAttributeNames": {"#s": "state", "#bid": "batch_id"},
            "ExpressionAttributeValues": {
                ":running": _serialize(_STATE_RUNNING),
            },
            "Limit": min(50, limit - len(pending)),
        }
        if last_evaluated_key:
            kwargs["ExclusiveStartKey"] = last_evaluated_key
        try:
            resp = ddb.scan(**kwargs)
        except (BotoCoreError, ClientError) as exc:
            logger.warning("batch poller scan failed: %s", exc)
            break
        for raw in resp.get("Items", []):
            item = _deserialize(raw)
            batch_ctx = item.get("batch_context") or {}
            if not isinstance(batch_ctx, dict):
                continue
            batch_id = str(batch_ctx.get("batch_id") or "").strip()
            if not batch_id:
                continue
            if str(batch_ctx.get("processing_status") or "").lower() == "ended":
                if batch_ctx.get("results_processed"):
                    continue
            pending.append(item)
            if len(pending) >= limit:
                break
        last_evaluated_key = resp.get("LastEvaluatedKey")
        if not last_evaluated_key:
            break
    return pending


def _poll_single_anthropic_batch_request(request: Dict[str, Any]) -> Dict[str, Any]:
    """Poll one batch-backed request; finalize via batch-results callback when ended."""
    from anthropic_batch import (
        alert_batch_subrequest_failure,
        batch_processing_ended,
        download_batch_results,
        get_messages_batch,
    )

    request_id = str(request.get("request_id") or "").strip()
    batch_context = dict(request.get("batch_context") or {})
    batch_id = str(batch_context.get("batch_id") or "").strip()
    if not request_id or not batch_id:
        return {"request_id": request_id, "skipped": True, "reason": "missing_batch_id"}

    from anthropic_batch import BATCH_POLL_INTERVAL_SECONDS

    last_polled_epoch = int(batch_context.get("last_polled_epoch") or 0)
    now_epoch = _unix_now()
    if last_polled_epoch and (now_epoch - last_polled_epoch) < BATCH_POLL_INTERVAL_SECONDS:
        return {
            "request_id": request_id,
            "batch_id": batch_id,
            "skipped": True,
            "reason": "poll_interval_not_elapsed",
            "seconds_until_next_poll": BATCH_POLL_INTERVAL_SECONDS - (now_epoch - last_polled_epoch),
        }

    api_key = _fetch_provider_api_key("anthropic", ANTHROPIC_API_KEY_SECRET_ID)
    status_payload = get_messages_batch(
        api_key=api_key,
        batch_id=batch_id,
        cert_bundle=_CERT_BUNDLE,
    )
    processing_status = str(status_payload.get("processing_status") or "").strip().lower()
    batch_context["processing_status"] = processing_status
    batch_context["last_polled_at"] = _now_z()
    batch_context["last_polled_epoch"] = now_epoch
    request["batch_context"] = batch_context
    request["updated_at"] = _now_z()
    request["updated_epoch"] = _unix_now()
    _update_request(request)

    if not batch_processing_ended(status_payload):
        return {
            "request_id": request_id,
            "batch_id": batch_id,
            "processing_status": processing_status,
            "finalized": False,
        }

    results_url = str(status_payload.get("results_url") or "").strip()
    if not results_url:
        return {
            "request_id": request_id,
            "batch_id": batch_id,
            "processing_status": processing_status,
            "finalized": False,
            "error": "missing_results_url",
        }

    results_jsonl = download_batch_results(
        api_key=api_key,
        results_url=results_url,
        cert_bundle=_CERT_BUNDLE,
    )
    for line in results_jsonl.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            item = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict):
            continue
        result_obj = item.get("result") if isinstance(item.get("result"), dict) else {}
        result_type = str(result_obj.get("type") or "").strip().lower()
        if result_type == "errored":
            error_payload = result_obj.get("error") if isinstance(result_obj.get("error"), dict) else {}
            alert_batch_subrequest_failure(
                _emit_structured_observability,
                request_id=request_id,
                dispatch_id=str(item.get("custom_id") or ""),
                batch_id=batch_id,
                custom_id=str(item.get("custom_id") or ""),
                error_type=str(error_payload.get("type") or "batch_error"),
                error_message=str(error_payload.get("message") or "batch sub-request failed"),
            )

    callback_event = {
        "headers": {"x-coordination-callback-token": str(request.get("callback_token") or "")},
        "body": json.dumps(
            {
                "batch_id": batch_id,
                "results_jsonl": results_jsonl,
                "model": ((request.get("provider_session") or {}).get("model") or DEFAULT_CLAUDE_AGENT_MODEL),
            }
        ),
    }
    callback_resp = _handle_anthropic_batch_results_callback(callback_event, request_id)
    latest = _get_request(request_id) or request
    latest_batch = dict(latest.get("batch_context") or {})
    latest_batch["results_processed"] = True
    latest_batch["processing_status"] = "ended"
    latest["batch_context"] = latest_batch
    _update_request(latest)

    return {
        "request_id": request_id,
        "batch_id": batch_id,
        "processing_status": "ended",
        "finalized": True,
        "callback_status": int(callback_resp.get("statusCode") or 0),
    }


def _handle_coordination_batch_poll(_event: Dict[str, Any]) -> Dict[str, Any]:
    """Scheduled poller: check Anthropic batch status every 60s (via rate(1 minute) rule)."""
    pending = _find_pending_batch_requests()
    outcomes: List[Dict[str, Any]] = []
    for request in pending:
        try:
            outcomes.append(_poll_single_anthropic_batch_request(request))
        except Exception as exc:
            logger.exception("batch poll failed request_id=%s", request.get("request_id"))
            outcomes.append(
                {
                    "request_id": request.get("request_id"),
                    "error": str(exc),
                    "finalized": False,
                }
            )
    return _response(
        200,
        {
            "success": True,
            "polled_count": len(outcomes),
            "outcomes": outcomes,
        },
    )


def _build_mcp_connectivity_check_commands() -> List[str]:
    check_py = """
import json
import sys
import urllib.request

for candidate in (
    "projects/enceladus/tools/enceladus-mcp-server",
    "projects/devops/tools/enceladus-mcp-server",
    "tools/enceladus-mcp-server",
    "/home/ec2-user/claude-code-dev/projects/devops/tools/enceladus-mcp-server",
    "/home/ec2-user/claude-code-dev/projects/enceladus/tools/enceladus-mcp-server",
):
    if candidate not in sys.path:
        sys.path.insert(0, candidate)

health = None
fallback_reason = None
capabilities_status = "unreachable"
governance_hash = ""
coordination_api_base = "https://enceladus.jreese.net/api/v1/coordination"
try:
    import dispatch_plan_generator as dpg
    health = dpg.test_connection_health()
    try:
        governance_hash = str(dpg.compute_governance_hash() or "")
    except Exception as gov_exc:
        fallback_reason = f"governance_hash:{gov_exc}"
    coordination_api_base = str(getattr(dpg, "COORDINATION_API_BASE", coordination_api_base) or coordination_api_base)
except Exception as exc:  # pragma: no cover - host runtime fallback
    fallback_reason = str(exc)

if health is None:
    import boto3
    health = {}
    try:
        boto3.client("dynamodb", region_name="us-west-2").describe_table(TableName="devops-project-tracker")
        health["dynamodb"] = "ok"
    except Exception:
        health["dynamodb"] = "unreachable"
    try:
        boto3.client("s3", region_name="us-west-2").list_objects_v2(Bucket="jreese-net", Prefix="mobile/v1/", MaxKeys=1)
        health["s3"] = "ok"
    except Exception:
        health["s3"] = "unreachable"
    try:
        req = urllib.request.Request(
            f"{coordination_api_base.rstrip('/')}/capabilities",
            method="GET",
            headers={"Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            capabilities_status = "ok" if getattr(resp, "status", 500) == 200 else "degraded"
    except Exception:
        capabilities_status = "unreachable"
    health["api_gateway"] = capabilities_status
    health["fallback"] = (
        "ok"
        if health["dynamodb"] == "ok" and health["s3"] == "ok" and health["api_gateway"] == "ok"
        else "degraded"
    )
    if fallback_reason:
        health["fallback_reason"] = fallback_reason[:300]

if capabilities_status != "ok":
    try:
        req = urllib.request.Request(
            f"{coordination_api_base.rstrip('/')}/capabilities",
            method="GET",
            headers={"Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            capabilities_status = "ok" if getattr(resp, "status", 500) == 200 else "degraded"
    except Exception:
        capabilities_status = "unreachable"

health["coordination_capabilities"] = capabilities_status
health["governance_hash"] = "ok" if len(governance_hash) >= 32 else "unreachable"

print("[INFO] Enceladus MCP connection health " + json.dumps(health, sort_keys=True))
if governance_hash:
    print("[INFO] Enceladus governance hash " + governance_hash)
required = {
    "dynamodb": health.get("dynamodb", "unreachable"),
    "s3": health.get("s3", "unreachable"),
    "api_gateway": health.get("api_gateway", "unreachable"),
    "coordination_capabilities": health.get("coordination_capabilities", "unreachable"),
    "governance_hash": health.get("governance_hash", "unreachable"),
}
sys.exit(0 if all(str(v).lower() == "ok" for v in required.values()) else 1)
""".strip()
    backoffs = " ".join(str(v) for v in MCP_CONNECTIVITY_BACKOFF_SECONDS)
    check_py_json = json.dumps(check_py)
    return [
        "MCP_CONN_OK=0",
        f"MCP_CHECK_SCRIPT_JSON={shlex.quote(check_py_json)}",
        (
            f"for MCP_BACKOFF in {backoffs}; do "
            "if python3 -c 'import json,sys; exec(json.loads(sys.argv[1]))' \"$MCP_CHECK_SCRIPT_JSON\" "
            ">/tmp/coordination_mcp_health.log 2>&1; then "
            "cat /tmp/coordination_mcp_health.log; MCP_CONN_OK=1; break; "
            "fi; "
            "cat /tmp/coordination_mcp_health.log || true; "
            "echo \"[WARNING] Enceladus MCP connectivity check failed; retrying in ${MCP_BACKOFF}s\"; "
            "sleep \"$MCP_BACKOFF\"; "
            "done"
        ),
        (
            "if [ \"$MCP_CONN_OK\" -ne 1 ]; then "
            "echo '[ERROR] Enceladus MCP connectivity validation failed after retries'; "
            f"echo {shlex.quote('COORDINATION_PREFLIGHT_ERROR=' + json.dumps({'stage': 'mcp_connectivity', 'code': 'connectivity_failed'}, sort_keys=True, separators=(',', ':')))}; "
            "exit 22; "
            "fi"
        ),
        f"echo {shlex.quote('COORDINATION_PREFLIGHT_OK=' + json.dumps({'stage': 'mcp_connectivity', 'status': 'ok'}, sort_keys=True, separators=(',', ':')))}",
        "echo 'COORDINATION_PREFLIGHT_MCP=pass'",
    ]


def _lookup_dispatch_execution_mode(request: Dict[str, Any], dispatch_id: str) -> str:
    if not dispatch_id:
        return str(request.get("execution_mode") or "unknown")
    dispatch_plan = request.get("dispatch_plan") or {}
    for dispatch in dispatch_plan.get("dispatches") or []:
        if str(dispatch.get("dispatch_id") or "") == dispatch_id:
            return str(dispatch.get("execution_mode") or request.get("execution_mode") or "unknown")
    outcome = (request.get("dispatch_outcomes") or {}).get(dispatch_id) or {}
    return str(outcome.get("execution_mode") or request.get("execution_mode") or "unknown")


def _callback_provider_for_execution_mode(execution_mode: str) -> str:
    mode = str(execution_mode or "").strip().lower()
    if mode.startswith("codex"):
        return "openai_codex"
    if mode.startswith("claude"):
        return "claude_agent_sdk"
    if mode.startswith("bedrock"):
        return "aws_bedrock_agent"
    return "aws_native"


def _append_dispatch_worklog(
    request: Dict[str, Any],
    *,
    dispatch_id: str,
    provider: str,
    execution_mode: str,
    outcome_state: str,
    summary: str,
    start_ts: Optional[str] = None,
    end_ts: Optional[str] = None,
) -> Dict[str, Any]:
    logs = list(request.get("dispatch_worklogs") or [])
    log_entry = {
        "dispatch_id": dispatch_id or "primary",
        "provider": provider or "unknown",
        "execution_mode": execution_mode or "unknown",
        "start_ts": start_ts or _now_z(),
        "end_ts": end_ts or _now_z(),
        "outcome_state": outcome_state,
        "summary": (summary or "")[:1000],
    }
    logs.append(log_entry)
    if len(logs) > DISPATCH_WORKLOG_MAX_ENTRIES:
        logs = logs[-DISPATCH_WORKLOG_MAX_ENTRIES:]
    request["dispatch_worklogs"] = logs
    return request


def _recent_dispatch_worklogs(request: Dict[str, Any], limit: int = 5) -> List[Dict[str, Any]]:
    logs = list(request.get("dispatch_worklogs") or [])
    return logs[-limit:]


def _build_result_payload(
    request: Dict[str, Any],
    *,
    state: str,
    summary: str,
    execution_id: Optional[str],
    provider: str,
    details: Optional[Dict[str, Any]] = None,
    feed_updates: Optional[Dict[str, Any]] = None,
    reason: Optional[str] = None,
) -> Dict[str, Any]:
    normalized_feed_updates = dict(feed_updates or {})
    items_modified = list(normalized_feed_updates.get("items_modified") or [])
    if not items_modified:
        items_modified = list(
            dict.fromkeys(
                ([request.get("feature_id")] if request.get("feature_id") else [])
                + list(request.get("dispatch_target_task_ids") or [])
                + list(request.get("task_ids") or [])
                + list(request.get("issue_ids") or [])
            )
        )
    normalized_feed_updates["items_modified"] = items_modified

    payload: Dict[str, Any] = {
        "state": state,
        "summary": (summary or "")[:2000],
        "execution_id": execution_id or None,
        "provider": provider,
        "details": details or {},
        "feed_updates": normalized_feed_updates,
    }
    if reason:
        payload["reason"] = reason
    if state == "failed":
        payload["last_worklogs"] = _recent_dispatch_worklogs(request, limit=5)
    return payload


def _is_timeout_failure(status: str, status_details: str, summary: str) -> bool:
    s = str(status or "").lower()
    d = str(status_details or "").lower()
    m = str(summary or "").lower()
    return "timeout" in s or "timedout" in s or "timeout" in d or "timed out" in d or "timeout" in m


def _extract_json_marker(blob: str, marker: str) -> Optional[Dict[str, Any]]:
    if not blob:
        return None
    for line in reversed(blob.splitlines()):
        if not line.startswith(marker):
            continue
        raw = line[len(marker) :].strip()
        if not raw:
            return None
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if isinstance(parsed, dict):
            return parsed
        return None
    return None


_SESSION_ARCHIVE_REDACTION_RULES: List[Tuple[str, re.Pattern[str], str]] = [
    (
        "aws_access_key_id",
        re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA|AGPA|AIPA|ANPA|A3T[A-Z0-9])[A-Z0-9]{16}\b"),
        "[REDACTED:aws_access_key_id]",
    ),
    (
        "bearer_token",
        re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9._~+/=-]{16,})"),
        r"\1[REDACTED:bearer_token]",
    ),
    (
        "secret_assignment",
        re.compile(
            r"(?im)\b([A-Z0-9_]*(?:SECRET|TOKEN|API_KEY|PASSWORD|PRIVATE_KEY)[A-Z0-9_]*)\s*=\s*([^\s\"']+)"
        ),
        r"\1=[REDACTED:secret_assignment]",
    ),
    (
        "api_key_kv",
        re.compile(r"(?im)\b(api[_-]?key|token|secret)\b\s*[:=]\s*([A-Za-z0-9._~+/=-]{12,})"),
        r"\1=[REDACTED:api_key_kv]",
    ),
    (
        "pem_private_key_block",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
        "[REDACTED:pem_private_key_block]",
    ),
]


def _redact_session_archive_content(raw: str) -> Tuple[str, List[str]]:
    text = str(raw or "")
    matches: List[str] = []
    for label, pattern, replacement in _SESSION_ARCHIVE_REDACTION_RULES:
        updated, count = pattern.subn(replacement, text)
        if count > 0:
            text = updated
            matches.extend([label] * count)
    return text, matches


def _session_archive_date_parts(timestamp_utc: str) -> Tuple[str, str, str]:
    ts = str(timestamp_utc or "").strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}T.*Z", ts):
        return ts[0:4], ts[5:7], ts[8:10]
    now = _now_z()
    return now[0:4], now[5:7], now[8:10]


def _next_session_turn_index(request: Dict[str, Any], turns: int) -> int:
    current = int(request.get("session_archive_turn_index") or 0)
    request["session_archive_turn_index"] = current + max(turns, 0)
    return current


def _buffer_session_archive_failure(*, key: str, records: List[Dict[str, Any]], error_message: str) -> str:
    pathlib.Path(COORDINATION_SESSION_ARCHIVE_BUFFER_DIR).mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_path = pathlib.Path(COORDINATION_SESSION_ARCHIVE_BUFFER_DIR) / f"failed-{stamp}-{uuid.uuid4().hex[:8]}.json"
    payload = {
        "bucket": COORDINATION_SESSION_ARCHIVE_BUCKET,
        "key": key,
        "error": error_message[:500],
        "records": records,
        "created_at": _now_z(),
    }
    out_path.write_text(json.dumps(payload, sort_keys=True, indent=2) + "\n")
    return str(out_path)


def _write_session_archive_records(
    *,
    request: Dict[str, Any],
    session_id: str,
    instance_id: str,
    dispatch_id: str,
    prompt_text: str,
    response_text: str,
    token_count: Optional[int] = None,
) -> Dict[str, Any]:
    if not COORDINATION_SESSION_ARCHIVE_ENABLED:
        return {"archived": False, "reason": "disabled"}
    if not session_id:
        return {"archived": False, "reason": "missing_session_id"}

    timestamp_utc = _now_z()
    year, month, day = _session_archive_date_parts(timestamp_utc)
    turn_start = _next_session_turn_index(request, 2)

    prompt_redacted, prompt_hits = _redact_session_archive_content(prompt_text)
    response_redacted, response_hits = _redact_session_archive_content(response_text)
    records: List[Dict[str, Any]] = [
        {
            "schema_version": COORDINATION_SESSION_ARCHIVE_SCHEMA_VERSION,
            "session_id": session_id,
            "ec2_instance_id": instance_id,
            "dispatch_id": dispatch_id,
            "timestamp_utc": timestamp_utc,
            "turn_index": turn_start,
            "role": "user",
            "content": prompt_redacted,
            "redaction_tags": sorted(set(prompt_hits)),
        },
        {
            "schema_version": COORDINATION_SESSION_ARCHIVE_SCHEMA_VERSION,
            "session_id": session_id,
            "ec2_instance_id": instance_id,
            "dispatch_id": dispatch_id,
            "timestamp_utc": timestamp_utc,
            "turn_index": turn_start + 1,
            "role": "assistant",
            "content": response_redacted,
            "redaction_tags": sorted(set(response_hits)),
        },
    ]
    if isinstance(token_count, int) and token_count >= 0:
        records[1]["token_count"] = token_count

    key = (
        f"{COORDINATION_SESSION_ARCHIVE_PREFIX.rstrip('/')}/"
        f"{year}/{month}/{day}/{session_id}/{turn_start:06d}-{dispatch_id or 'primary'}.json.gz"
    )
    payload_bytes = gzip.compress((json.dumps(records, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8"))
    s3 = _get_s3()

    last_error: Optional[Exception] = None
    for attempt in range(1, COORDINATION_SESSION_ARCHIVE_RETRY_ATTEMPTS + 1):
        try:
            s3.put_object(
                Bucket=COORDINATION_SESSION_ARCHIVE_BUCKET,
                Key=key,
                Body=payload_bytes,
                ContentType="application/json",
                ContentEncoding="gzip",
                Metadata={
                    "schema_version": COORDINATION_SESSION_ARCHIVE_SCHEMA_VERSION,
                    "session_id": session_id[:256],
                    "dispatch_id": (dispatch_id or "primary")[:256],
                },
            )
            return {
                "archived": True,
                "bucket": COORDINATION_SESSION_ARCHIVE_BUCKET,
                "key": key,
                "records": len(records),
                "session_id": session_id,
                "turn_index_start": turn_start,
                "redaction_count": len(prompt_hits) + len(response_hits),
            }
        except (ClientError, BotoCoreError) as exc:
            last_error = exc
            if attempt >= COORDINATION_SESSION_ARCHIVE_RETRY_ATTEMPTS:
                break
            time.sleep(min(2.0, 0.2 * (2 ** (attempt - 1))))

    buffered_path = _buffer_session_archive_failure(
        key=key,
        records=records,
        error_message=str(last_error or "unknown_archive_error"),
    )
    logger.warning(
        "Session archive write failed; buffered locally path=%s key=%s",
        buffered_path,
        key,
    )
    return {
        "archived": False,
        "bucket": COORDINATION_SESSION_ARCHIVE_BUCKET,
        "key": key,
        "session_id": session_id,
        "turn_index_start": turn_start,
        "buffered_path": buffered_path,
        "error": str(last_error or "unknown_archive_error")[:500],
    }


def _derive_session_archive_payload(
    request: Dict[str, Any],
    dispatch: Dict[str, Any],
    *,
    provider_result: Optional[Dict[str, Any]],
    full_stdout: str,
    summary: str,
    instance_id: str,
) -> Dict[str, Any]:
    provider_session = request.get("provider_session") or {}
    session_id = str(
        provider_session.get("session_id")
        or provider_session.get("thread_id")
        or provider_session.get("provider_session_id")
        or (provider_result or {}).get("session_id")
        or (provider_result or {}).get("thread_id")
        or dispatch.get("dispatch_id")
        or request.get("request_id")
        or ""
    ).strip()

    prompt_text = str(
        dispatch.get("prompt_submitted")
        or request.get("prompt")
        or ""
    )
    response_text = str(
        (provider_result or {}).get("summary")
        or (provider_result or {}).get("result")
        or full_stdout
        or summary
        or ""
    )

    token_count_val = (provider_result or {}).get("token_count")
    token_count = token_count_val if isinstance(token_count_val, int) else None
    dispatch_id = str(dispatch.get("dispatch_id") or "primary")

    return _write_session_archive_records(
        request=request,
        session_id=session_id,
        instance_id=instance_id,
        dispatch_id=dispatch_id,
        prompt_text=prompt_text,
        response_text=response_text,
        token_count=token_count,
    )


def _build_ssm_commands(
    request: Dict[str, Any],
    execution_mode: str,
    prompt: Optional[str],
    dispatch_id: str = "primary",
) -> List[str]:
    project = request["project_id"]
    feature_id = request.get("feature_id")
    request_id = request["request_id"]
    provider_session = request.get("provider_session") or {}

    resolved_prompt = str(prompt or "").strip() or _default_dispatch_prompt(request)
    managed_prompt = _prepend_managed_session_bootstrap(resolved_prompt, project)
    escaped_prompt = json.dumps(managed_prompt)
    escaped_thread_id = json.dumps(str(provider_session.get("thread_id") or provider_session.get("session_id") or ""))
    escaped_fork_thread_id = json.dumps(
        str(provider_session.get("fork_from_thread_id") or provider_session.get("fork_from_session_id") or "")
    )
    provider_model = str(provider_session.get("model") or "")
    if execution_mode == "claude_agent_sdk" and not provider_model:
        provider_model = DEFAULT_CLAUDE_AGENT_MODEL
    escaped_model = json.dumps(provider_model)
    escaped_provider_session_id = json.dumps(
        str(provider_session.get("provider_session_id") or provider_session.get("session_id") or "")
    )
    escaped_session_id = json.dumps(str(provider_session.get("session_id") or provider_session.get("thread_id") or ""))
    escaped_fork_session_id = json.dumps(
        str(provider_session.get("fork_from_session_id") or provider_session.get("fork_from_thread_id") or "")
    )
    permission_mode = str(provider_session.get("permission_mode") or "")
    if execution_mode == "claude_agent_sdk" and not permission_mode:
        permission_mode = "acceptEdits"
    escaped_permission_mode = json.dumps(permission_mode)
    interface_mode = str(
        provider_session.get("interface_mode") or _ENCELADUS_DEFAULT_INTERFACE_MODE
    ).strip().lower()
    if interface_mode not in _ENCELADUS_INTERFACE_MODES:
        interface_mode = _ENCELADUS_DEFAULT_INTERFACE_MODE
    escaped_interface_mode = json.dumps(interface_mode)
    allowed_tools = provider_session.get("allowed_tools")
    if not isinstance(allowed_tools, list) or not allowed_tools:
        if interface_mode == "code":
            allowed_tools = sorted(_ENCELADUS_CODE_MODE_TOOLS)
        else:
            allowed_tools = sorted(_ENCELADUS_ALLOWED_RAW_TOOLS)
    normalized_allowed_tools = [str(tool).strip() for tool in allowed_tools if str(tool).strip()]
    escaped_allowed_tools_csv = json.dumps(",".join(normalized_allowed_tools))
    escaped_allowed_tools_json = json.dumps(json.dumps(normalized_allowed_tools))
    allowed_raw_tools = provider_session.get("allowed_raw_tools")
    if not isinstance(allowed_raw_tools, list) or not allowed_raw_tools:
        allowed_raw_tools = sorted(_ENCELADUS_ALLOWED_RAW_TOOLS)
    normalized_allowed_raw_tools = [
        str(tool).strip() for tool in allowed_raw_tools if str(tool).strip()
    ]
    escaped_allowed_raw_tools_csv = json.dumps(",".join(normalized_allowed_raw_tools))
    escaped_allowed_raw_tools_json = json.dumps(json.dumps(normalized_allowed_raw_tools))

    # Derive HOME from HOST_V2_WORK_ROOT (e.g. /home/ec2-user/claude-code-dev -> /home/ec2-user)
    host_v2_home = "/".join(HOST_V2_WORK_ROOT.rstrip("/").split("/")[:4]) or "/home/ec2-user"

    callback_url = f"{COORDINATION_PUBLIC_BASE_URL.rstrip('/')}/api/v1/coordination/requests/{request_id}/callback"
    callback_token = str(request.get("callback_token") or "")
    callback_provider = _callback_provider_for_execution_mode(execution_mode)
    callback_payload_script = (
        "import json, os, sys;"
        "rc=int(sys.argv[1]);"
        "state='succeeded' if rc==0 else 'failed';"
        "summary='worker runtime completed' if rc==0 else f'worker runtime failed (exit={rc})';"
        "dispatch_id=os.environ.get('COORDINATION_DISPATCH_ID','');"
        "provider=os.environ.get('COORDINATION_CALLBACK_PROVIDER','aws_native');"
        "exec_mode=os.environ.get('COORDINATION_EXECUTION_MODE','unknown');"
        "payload={"
        "'provider':provider,"
        "'state':state,"
        "'dispatch_id':dispatch_id,"
        "'execution_id':dispatch_id,"
        "'summary':summary,"
        "'details':{"
        "'execution_mode':exec_mode,"
        "'exit_code':rc,"
        "'request_id':os.environ.get('COORDINATION_REQUEST_ID','')"
        "}"
        "};"
        "print(json.dumps(payload, separators=(',',':')))"
    )

    commands: List[str] = [
        "set -euo pipefail",
        # SSM RunCommand env preamble — SSM sessions run as root with empty HOME
        # and minimal PATH. Set env vars to match interactive ec2-user session.
        f"export HOME={host_v2_home}",
        f"export PATH={host_v2_home}/.local/bin:/home/linuxbrew/.linuxbrew/bin:/home/linuxbrew/.linuxbrew/sbin:$PATH",
        f"cd {HOST_V2_WORK_ROOT}",
        f"export PROJECT={project}",
        f"export AWS_REGION={DYNAMODB_REGION}",
        f"export AWS_DEFAULT_REGION={DYNAMODB_REGION}",
        f"export COORDINATION_CALLBACK_URL={json.dumps(callback_url)}",
        f"export COORDINATION_CALLBACK_TOKEN={json.dumps(callback_token)}",
        f"export COORDINATION_CALLBACK_PROVIDER={json.dumps(callback_provider)}",
        f"export COORDINATION_EXECUTION_MODE={json.dumps(execution_mode)}",
        (
            "if aws configure list-profiles 2>/dev/null | grep -qx "
            f"'{HOST_V2_AWS_PROFILE}'; then export AWS_PROFILE={HOST_V2_AWS_PROFILE}; "
            "else unset AWS_PROFILE; fi"
        ),
        (
            "__coordination_callback_on_exit() { "
            "COORD_RC=$?; "
            "if [ -z \"${COORDINATION_CALLBACK_URL:-}\" ] || [ -z \"${COORDINATION_CALLBACK_TOKEN:-}\" ]; then "
            "  return 0; "
            "fi; "
            f"COORDINATION_CALLBACK_PAYLOAD=$(python3 -c {shlex.quote(callback_payload_script)} \"$COORD_RC\" 2>/dev/null || "
            "echo '{\"provider\":\"aws_native\",\"state\":\"failed\",\"summary\":\"callback payload generation failed\"}'); "
            "curl -sS --max-time 10 "
            "-H 'Content-Type: application/json' "
            "-H \"X-Coordination-Callback-Token: ${COORDINATION_CALLBACK_TOKEN}\" "
            "-X POST \"${COORDINATION_CALLBACK_URL}\" "
            "-d \"${COORDINATION_CALLBACK_PAYLOAD}\" >/tmp/coordination_callback_response.log 2>&1 || true; "
            "}; "
            "trap '__coordination_callback_on_exit' EXIT"
        ),
        "if ! command -v python3 >/dev/null 2>&1; then "
        "echo '[ERROR] python3 not found on host-v2'; "
        f"echo {shlex.quote('COORDINATION_PREFLIGHT_ERROR=' + json.dumps({'stage': 'runtime', 'code': 'python_missing'}, sort_keys=True, separators=(',', ':')))}; "
        "exit 30; fi",
        "echo 'COORDINATION_PREFLIGHT_PYTHON=pass'",
        (
            "if ! python3 -c \"import boto3, yaml\" >/dev/null 2>&1; then "
            "python3 -m ensurepip --upgrade >/dev/null 2>&1 || true; "
            "python3 -m pip install --user --break-system-packages --quiet boto3 PyYAML >/dev/null 2>&1 || true; "
            "fi"
        ),
        (
            "if ! python3 -c \"import boto3, yaml\" >/dev/null 2>&1; then "
            "echo '[ERROR] boto3/PyYAML unavailable after bootstrap'; "
            f"echo {shlex.quote('COORDINATION_PREFLIGHT_ERROR=' + json.dumps({'stage': 'runtime', 'code': 'boto3_unavailable'}, sort_keys=True, separators=(',', ':')))}; "
            "exit 31; "
            "fi"
        ),
        "echo 'COORDINATION_PREFLIGHT_BOTO3=pass'",
        "aws sts get-caller-identity",
        (
            f"python3 tools/context_sync.py --project {project} --skip-records; "
            f"python3 tools/tracker.py pending-updates --project {project} || true; "
        ),
    ]
    commands.extend(_build_dispatch_payload_commands(request, execution_mode, dispatch_id))
    commands.extend(_build_mcp_connectivity_check_commands())
    commands.extend(_build_provider_rotation_check_commands(execution_mode))
    commands.append(
        f"echo {shlex.quote('COORDINATION_PREFLIGHT_OK=' + json.dumps({'stage': 'runtime', 'status': 'ok'}, sort_keys=True, separators=(',', ':')))}"
    )

    if feature_id:
        commands.append(
            (
                "python3 tools/tracker.py log "
                f"{feature_id} worklog "
                f"\"Coordination request {request_id} started on host-v2 via SSM.\""
            )
        )

    if execution_mode == "preflight":
        commands.append("echo '[INFO] preflight mode complete - provider checks passed'")
    elif execution_mode == "codex_full_auto":
        commands.extend(_build_mcp_profile_bootstrap_commands())
        commands.extend(
            _build_secret_fetch_commands(
                provider_label="openai",
                secret_id=OPENAI_API_KEY_SECRET_ID,
                exported_var="CODEX_API_KEY",
                exit_code=18,
            )
        )
        commands.extend(
            [
                f"COORDINATION_PROMPT={escaped_prompt}",
                "if command -v codex >/dev/null 2>&1; then",
                (
                    "  timeout "
                    f"{HOST_V2_TIMEOUT_SECONDS} "
                    "./launch_devops_codex.sh \"$COORDINATION_PROMPT\""
                ),
                "else",
                "  echo '[ERROR] codex binary not found on host-v2'",
                "  exit 16",
                "fi",
            ]
        )
    elif execution_mode == "codex_app_server":
        commands.extend(_build_mcp_profile_bootstrap_commands())
        commands.extend(
            _build_secret_fetch_commands(
                provider_label="openai",
                secret_id=OPENAI_API_KEY_SECRET_ID,
                exported_var="CODEX_API_KEY",
                exit_code=18,
            )
        )
        commands.extend(
            [
                f"COORDINATION_PROMPT={escaped_prompt}",
                f"COORDINATION_PROVIDER_THREAD_ID={escaped_thread_id}",
                f"COORDINATION_PROVIDER_FORK_THREAD_ID={escaped_fork_thread_id}",
                f"COORDINATION_PROVIDER_MODEL={escaped_model}",
                f"COORDINATION_PROVIDER_SESSION_ID={escaped_provider_session_id}",
                "if [ -x ./launch_devops_codex_app_server.sh ]; then",
                (
                    "  timeout "
                    f"{HOST_V2_TIMEOUT_SECONDS} "
                    "./launch_devops_codex_app_server.sh \"$COORDINATION_PROMPT\""
                ),
                "elif [ -x ./projects/devops/tools/agentcli-host-v2/launch_devops_codex_app_server.sh ]; then",
                (
                    "  timeout "
                    f"{HOST_V2_TIMEOUT_SECONDS} "
                    "./projects/devops/tools/agentcli-host-v2/launch_devops_codex_app_server.sh \"$COORDINATION_PROMPT\""
                ),
                "else",
                "  echo '[ERROR] codex app-server launcher not found on host-v2'",
                "  exit 20",
                "fi",
            ]
        )
    elif execution_mode == "claude_headless":
        commands.extend(_build_mcp_profile_bootstrap_commands())
        commands.extend(
            _build_secret_fetch_commands(
                provider_label="anthropic",
                secret_id=ANTHROPIC_API_KEY_SECRET_ID,
                exported_var="ANTHROPIC_API_KEY",
                exit_code=19,
            )
        )
        commands.extend(
            [
                f"COORDINATION_PROMPT={escaped_prompt}",
                "if command -v claude >/dev/null 2>&1; then",
                f"  timeout {HOST_V2_TIMEOUT_SECONDS} claude \"$COORDINATION_PROMPT\"",
                "else",
                "  echo '[ERROR] claude binary not found on host-v2'",
                "  exit 17",
                "fi",
            ]
        )
    elif execution_mode == "claude_agent_sdk":
        commands.extend(_build_mcp_profile_bootstrap_commands())
        commands.extend(
            _build_secret_fetch_commands(
                provider_label="anthropic",
                secret_id=ANTHROPIC_API_KEY_SECRET_ID,
                exported_var="ANTHROPIC_API_KEY",
                exit_code=19,
            )
        )
        commands.extend(
            [
                f"COORDINATION_PROMPT={escaped_prompt}",
                f"COORDINATION_PROVIDER_SESSION_ID={escaped_session_id}",
                f"COORDINATION_PROVIDER_FORK_FROM_SESSION_ID={escaped_fork_session_id}",
                f"COORDINATION_PROVIDER_MODEL={escaped_model}",
                f"COORDINATION_PERMISSION_MODE={escaped_permission_mode}",
                f"COORDINATION_INTERFACE_MODE={escaped_interface_mode}",
                f"COORDINATION_ALLOWED_TOOLS={escaped_allowed_tools_csv}",
                f"COORDINATION_ALLOWED_TOOLS_JSON={escaped_allowed_tools_json}",
                f"COORDINATION_ALLOWED_RAW_TOOLS={escaped_allowed_raw_tools_csv}",
                f"COORDINATION_ALLOWED_RAW_TOOLS_JSON={escaped_allowed_raw_tools_json}",
                "if [ -x ./projects/devops/tools/agentcli-host-v2/launch_devops_claude_agent_sdk.sh ]; then",
                (
                    "  timeout "
                    f"{HOST_V2_TIMEOUT_SECONDS} "
                    "./projects/devops/tools/agentcli-host-v2/launch_devops_claude_agent_sdk.sh \"$COORDINATION_PROMPT\""
                ),
                "elif command -v claude >/dev/null 2>&1; then",
                f"  timeout {HOST_V2_TIMEOUT_SECONDS} claude \"$COORDINATION_PROMPT\"",
                (
                    "  python3 -c 'import json,os,time; "
                    "sid=os.getenv(\"COORDINATION_PROVIDER_SESSION_ID\") or f\"claude-sdk-{int(time.time())}\"; "
                    "payload={"
                    "\"session_id\":sid,"
                    "\"fork_from_session_id\":os.getenv(\"COORDINATION_PROVIDER_FORK_FROM_SESSION_ID\") or None,"
                    "\"model\":os.getenv(\"COORDINATION_PROVIDER_MODEL\") or None,"
                    "\"permission_mode\":os.getenv(\"COORDINATION_PERMISSION_MODE\") or None,"
                    "\"interface_mode\":os.getenv(\"COORDINATION_INTERFACE_MODE\") or None,"
                    "\"allowed_tools\":(os.getenv(\"COORDINATION_ALLOWED_TOOLS\") or \"\").split(\",\") if os.getenv(\"COORDINATION_ALLOWED_TOOLS\") else [],"
                    "\"allowed_raw_tools\":(os.getenv(\"COORDINATION_ALLOWED_RAW_TOOLS\") or \"\").split(\",\") if os.getenv(\"COORDINATION_ALLOWED_RAW_TOOLS\") else [],"
                    "\"completed_at\":time.strftime(\"%Y-%m-%dT%H:%M:%SZ\", time.gmtime())"
                    "}; "
                    "print(\"COORDINATION_CLAUDE_SDK_RESULT=\"+json.dumps(payload, separators=(\",\",\":\")))'"
                ),
                "else",
                "  echo '[ERROR] claude sdk launcher and claude binary not found on host-v2'",
                "  exit 23",
                "fi",
            ]
        )

    return commands


def _send_dispatch(
    request: Dict[str, Any],
    execution_mode: str,
    prompt: Optional[str],
    dispatch_id: str,
    host_allocation: str = "auto",
) -> Dict[str, Any]:
    ssm = _get_ssm()
    dispatch_target = _resolve_host_dispatch_target(
        request,
        execution_mode,
        dispatch_id,
        host_allocation=host_allocation,
    )
    target_instance_id = str(dispatch_target.get("instance_id") or HOST_V2_INSTANCE_ID)
    commands = _build_ssm_commands(request, execution_mode, prompt, dispatch_id)
    timeout_ceiling = max(60, DISPATCH_TIMEOUT_CEILING_SECONDS)
    timeout_seconds = min(max(HOST_V2_TIMEOUT_SECONDS, 60), timeout_ceiling)
    started = time.perf_counter()

    try:
        resp = ssm.send_command(
            DocumentName=SSM_DOCUMENT_NAME,
            InstanceIds=[target_instance_id],
            Parameters={
                "commands": commands,
                "executionTimeout": [str(timeout_seconds)],
            },
            CloudWatchOutputConfig={
                "CloudWatchOutputEnabled": True,
                "CloudWatchLogGroupName": WORKER_RUNTIME_LOG_GROUP,
            },
            TimeoutSeconds=timeout_seconds,
            Comment=f"Coordination request {request['request_id']} ({execution_mode})",
        )
    except (BotoCoreError, ClientError) as exc:
        error_code = "ssm_send_command_failed"
        if isinstance(exc, ClientError):
            error_code = str(exc.response.get("Error", {}).get("Code") or error_code)
        _emit_structured_observability(
            component="coordination_api",
            event="dispatch_send_command",
            request_id=str(request.get("request_id") or ""),
            dispatch_id=dispatch_id,
            tool_name="ssm.send_command",
            latency_ms=int((time.perf_counter() - started) * 1000),
            error_code=error_code,
            extra={
                "execution_mode": execution_mode,
                "instance_id": target_instance_id,
                "host_kind": dispatch_target.get("host_kind"),
                "worker_log_group": WORKER_RUNTIME_LOG_GROUP,
            },
        )
        if str(dispatch_target.get("host_kind") or "") == "fleet":
            try:
                _get_ec2().terminate_instances(InstanceIds=[target_instance_id])
            except Exception:
                logger.warning(
                    "failed terminating fleet instance after send_command failure: %s",
                    target_instance_id,
                )
        raise RuntimeError(f"SSM dispatch failed: {exc}") from exc

    command = resp.get("Command") or {}
    _emit_structured_observability(
        component="coordination_api",
        event="dispatch_send_command",
        request_id=str(request.get("request_id") or ""),
        dispatch_id=dispatch_id,
        tool_name="ssm.send_command",
        latency_ms=int((time.perf_counter() - started) * 1000),
        error_code="",
        extra={
            "execution_mode": execution_mode,
            "instance_id": target_instance_id,
            "command_id": command.get("CommandId"),
            "host_kind": dispatch_target.get("host_kind"),
            "worker_log_group": WORKER_RUNTIME_LOG_GROUP,
        },
    )
    prompt_submitted = _prepend_managed_session_bootstrap(
        str(prompt or ""),
        str(request.get("project_id") or ""),
    )
    return {
        "dispatch_id": dispatch_id,
        "command_id": command.get("CommandId"),
        "document_name": SSM_DOCUMENT_NAME,
        "instance_id": target_instance_id,
        "region": SSM_REGION,
        "sent_at": _now_z(),
        "execution_mode": execution_mode,
        "host_kind": dispatch_target.get("host_kind"),
        "host_allocation": dispatch_target.get("host_allocation"),
        "host_source": dispatch_target.get("host_source"),
        "host_launch_template_id": dispatch_target.get("launch_template_id"),
        "host_launch_template_version": dispatch_target.get("launch_template_version"),
        "host_launched_at": dispatch_target.get("launched_at"),
        "host_ready_at": dispatch_target.get("ready_at"),
        "host_instance_ttl_seconds": dispatch_target.get("instance_ttl_seconds"),
        "coordination_request_id": request.get("request_id"),
        "project_id": request.get("project_id"),
        "timeout_seconds": timeout_seconds,
        "provider_secret_refs": [
            ref
            for ref in (
                OPENAI_API_KEY_SECRET_ID if "openai" in _providers_for_execution_mode(execution_mode) else None,
                ANTHROPIC_API_KEY_SECRET_ID if "anthropic" in _providers_for_execution_mode(execution_mode) else None,
            )
            if ref
        ],
        "enceladus_mcp_profile_installer": HOST_V2_ENCELADUS_MCP_INSTALLER,
        "prompt_submitted": prompt_submitted,
    }


def _refresh_request_from_ssm(request: Dict[str, Any]) -> Dict[str, Any]:
    if request.get("state") != _STATE_RUNNING:
        return request

    dispatch = request.get("dispatch") or {}
    command_id = dispatch.get("command_id")
    if not command_id:
        return request
    instance_id = str(dispatch.get("instance_id") or HOST_V2_INSTANCE_ID)

    ssm = _get_ssm()

    try:
        inv = ssm.get_command_invocation(CommandId=command_id, InstanceId=instance_id)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code")
        if code in {"InvocationDoesNotExist", "InvalidCommandId"}:
            return request
        raise

    status = (inv.get("Status") or "").lower()
    status_details = inv.get("StatusDetails") or ""
    full_stdout = inv.get("StandardOutputContent") or ""
    full_stderr = inv.get("StandardErrorContent") or ""
    stdout = full_stdout[:4000]
    stderr = full_stderr[:4000]
    preflight_error = (
        _extract_json_marker(stdout, "COORDINATION_PREFLIGHT_ERROR=")
        or _extract_json_marker(stderr, "COORDINATION_PREFLIGHT_ERROR=")
    )
    preflight_ok = (
        _extract_json_marker(stdout, "COORDINATION_PREFLIGHT_OK=")
        or _extract_json_marker(stderr, "COORDINATION_PREFLIGHT_OK=")
    )
    provider_preflight = (
        _extract_json_marker(stdout, "COORDINATION_PROVIDER_PREFLIGHT=")
        or _extract_json_marker(stderr, "COORDINATION_PROVIDER_PREFLIGHT=")
    )
    provider_result: Optional[Dict[str, Any]] = None
    dispatch_started_epoch = int(request.get("dispatch_started_epoch") or 0)
    if (
        dispatch_started_epoch > 0
        and _unix_now() > dispatch_started_epoch + (HOST_V2_TIMEOUT_SECONDS * DEAD_LETTER_TIMEOUT_MULTIPLIER)
    ):
        _move_to_dead_letter(
            request,
            "Request exceeded running timeout window (2x dispatch timeout)",
            failure_class="network_timeout",
        )
        _update_request(request)
        _finalize_tracker_from_request(request)
        return request

    status_compact = status.replace(" ", "").replace("_", "")
    if status in {"pending", "delayed"} or status_compact == "inprogress":
        request["dispatch"] = {
            **dispatch,
            "last_ssm_status": status,
            "last_ssm_status_details": status_details,
            "last_polled_at": _now_z(),
        }
        _update_request(request)
        return request

    terminal_state = "succeeded" if status == "success" else "failed"
    reason = f"SSM command reached terminal status {status} ({status_details})"
    if terminal_state == "failed" and preflight_error:
        error_code = str(preflight_error.get("code") or "preflight_failed")
        reason = f"Host preflight failed ({error_code})"

    _append_state_transition(
        request,
        terminal_state,
        reason,
        extra={"ssm_status": status, "ssm_status_details": status_details},
    )
    if (dispatch.get("execution_mode") or "") == "codex_app_server":
        provider_result = _extract_json_marker(full_stdout, "COORDINATION_APP_SERVER_RESULT=")
        if provider_result is None:
            provider_result = _extract_json_marker(full_stderr, "COORDINATION_APP_SERVER_RESULT=")
        if provider_result:
            codex_session = _mcp.codex_turn_complete(
                request_id=request.get("request_id", ""),
                command_id=str(command_id or ""),
                provider_result=provider_result,
                existing_provider_session=request.get("provider_session") or {},
            )
            request["provider_session"] = {
                **(request.get("provider_session") or {}),
                **codex_session,
            }
    elif (dispatch.get("execution_mode") or "") == "claude_agent_sdk":
        provider_result = _extract_json_marker(full_stdout, "COORDINATION_CLAUDE_SDK_RESULT=")
        if provider_result is None:
            provider_result = _extract_json_marker(full_stderr, "COORDINATION_CLAUDE_SDK_RESULT=")
        if provider_result:
            request["provider_session"] = {
                **(request.get("provider_session") or {}),
                "provider": "claude_agent_sdk",
                "session_id": provider_result.get("session_id"),
                "fork_from_session_id": provider_result.get("fork_from_session_id"),
                "model": provider_result.get("model"),
                "permission_mode": provider_result.get("permission_mode"),
                "allowed_tools": provider_result.get("allowed_tools"),
                "completed_at": provider_result.get("completed_at"),
            }

    request["dispatch"] = {
        **dispatch,
        "last_ssm_status": status,
        "last_ssm_status_details": status_details,
        "last_polled_at": _now_z(),
        "completed_at": _now_z(),
    }
    summary = reason
    if provider_result and provider_result.get("thread_id"):
        summary = (
            f"{reason}; thread={provider_result.get('thread_id')} "
            f"turn={provider_result.get('turn_id')}"
        )
    if provider_result and provider_result.get("session_id"):
        summary = f"{reason}; session={provider_result.get('session_id')}"
    archive_result: Dict[str, Any] = {}
    execution_mode = str(dispatch.get("execution_mode") or "")
    if execution_mode in {"codex_full_auto", "codex_app_server"}:
        try:
            archive_result = _derive_session_archive_payload(
                request,
                dispatch,
                provider_result=provider_result,
                full_stdout=full_stdout,
                summary=summary,
                instance_id=instance_id,
            )
        except Exception as exc:
            logger.warning("Session archive pipeline failed for request %s: %s", request.get("request_id"), exc)
            archive_result = {"archived": False, "error": str(exc)[:500]}
    timeout_failure = terminal_state == "failed" and _is_timeout_failure(status, status_details, summary)
    request = _append_dispatch_worklog(
        request,
        dispatch_id=str(dispatch.get("dispatch_id") or "primary"),
        provider=str(dispatch.get("provider") or "host_v2"),
        execution_mode=str(dispatch.get("execution_mode") or request.get("execution_mode") or "unknown"),
        outcome_state=terminal_state,
        summary=summary,
        start_ts=str(dispatch.get("sent_at") or ""),
        end_ts=_now_z(),
    )
    request["result"] = _build_result_payload(
        request,
        state=terminal_state,
        summary=summary,
        execution_id=str(command_id or ""),
        provider=str(dispatch.get("provider") or "host_v2"),
        details={
            "stdout_tail": stdout,
            "stderr_tail": stderr,
            "provider_result": provider_result,
            "ssm_status": status,
            "ssm_status_details": status_details,
            "instance_id": instance_id,
            "preflight_error": preflight_error,
            "preflight_ok": preflight_ok,
            "provider_preflight": provider_preflight,
            "session_archive": archive_result,
        },
        reason="timeout" if timeout_failure else None,
    )
    _release_dispatch_lock(request, "ssm_terminal")
    request = _cleanup_dispatch_host(request, "ssm_terminal")

    _update_request(request)
    _finalize_tracker_from_request(request)
    return request


# ---------------------------------------------------------------------------
# Tracker lifecycle updates tied to coordination request state
# ---------------------------------------------------------------------------


def _finalize_tracker_from_request(request: Dict[str, Any]) -> None:
    state = request.get("state")
    rid = request["request_id"]
    task_ids = list(request.get("task_ids") or [])
    dispatch_target_task_ids = [
        task_id
        for task_id in _request_dispatch_target_task_ids(request)
        if task_id not in set(task_ids)
    ]
    issue_ids = list(request.get("issue_ids") or [])
    feature_id = request.get("feature_id")
    provider = (
        str((request.get("provider_session") or {}).get("provider") or "")
        or str(request.get("execution_provider") or "")
    )
    dispatch_id = str((request.get("dispatch") or {}).get("dispatch_id") or "")
    governance_hash = str(request.get("governance_hash") or "")

    if state in {"succeeded", "failed", "cancelled", "dead_letter"}:
        try:
            _cancel_coordination_linked_subscriptions(rid, terminal_state=state)
        except Exception as exc:
            logger.warning("Failed cancelling coordination-linked subscriptions for %s: %s", rid, exc)

    if state == "succeeded":
        # ENC-ISS-282: coordination lifecycle advances tasks in-progress -> closed
        # and features in-progress -> completed. Fail-closed if a task/feature is
        # already terminal (closed/completed) or in an unexpected state.
        for tid in task_ids:
            _set_tracker_status(
                tid,
                "closed",
                f"Coordination request {rid} completed successfully.",
                "in-progress",
                governance_hash=governance_hash,
                coordination_request_id=rid,
                dispatch_id=dispatch_id,
                provider=provider,
            )
        if feature_id:
            _set_tracker_status(
                feature_id,
                "completed",
                f"Coordination request {rid} completed successfully.",
                "in-progress",
                governance_hash=governance_hash,
                coordination_request_id=rid,
                dispatch_id=dispatch_id,
                provider=provider,
            )
        for tid in dispatch_target_task_ids:
            _append_tracker_history(
                tid,
                "worklog",
                f"Coordination request {rid} succeeded; existing governed task remained authoritative.",
                governance_hash=governance_hash,
                coordination_request_id=rid,
                dispatch_id=dispatch_id,
                provider=provider,
            )
        for iid in issue_ids:
            _append_tracker_history(
                iid,
                "worklog",
                f"Coordination request {rid} succeeded; issue retained for audit trail.",
                governance_hash=governance_hash,
                coordination_request_id=rid,
                dispatch_id=dispatch_id,
                provider=provider,
            )
        return

    if state in {"failed", "cancelled", "dead_letter"}:
        detail = request.get("result", {}).get("summary") or f"Request ended in state {state}."
        if feature_id:
            _append_tracker_history(
                feature_id,
                "worklog",
                f"Coordination request {rid} {state}: {detail}",
                governance_hash=governance_hash,
                coordination_request_id=rid,
                dispatch_id=dispatch_id,
                provider=provider,
            )
        for tid in task_ids:
            _append_tracker_history(
                tid,
                "worklog",
                f"Coordination request {rid} {state}: {detail}",
                governance_hash=governance_hash,
                coordination_request_id=rid,
                dispatch_id=dispatch_id,
                provider=provider,
            )
        for tid in dispatch_target_task_ids:
            _append_tracker_history(
                tid,
                "worklog",
                f"Coordination request {rid} {state}: {detail}",
                governance_hash=governance_hash,
                coordination_request_id=rid,
                dispatch_id=dispatch_id,
                provider=provider,
            )
        for iid in issue_ids:
            _append_tracker_history(
                iid,
                "worklog",
                f"Coordination request {rid} {state}: {detail}",
                governance_hash=governance_hash,
                coordination_request_id=rid,
                dispatch_id=dispatch_id,
                provider=provider,
            )


def _safe_json_dict(raw: Any) -> Dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def _subscription_scope_matches(
    subscription: Dict[str, Any],
    *,
    project_id: str,
    item_ids: Sequence[str],
    coordination_request_id: str,
) -> bool:
    if str(subscription.get("state") or "").lower() != "active":
        return False
    if str(subscription.get("delivery_mode") or "").lower() != "push":
        return False

    sub_coord = str(subscription.get("coordination_request_id") or "")
    if sub_coord and sub_coord != coordination_request_id:
        return False

    scope = _safe_json_dict(subscription.get("scope_json"))
    scope_project = str(scope.get("project_id") or "").strip()
    if scope_project and scope_project != project_id:
        return False

    scope_record_ids = {
        str(record_id).strip()
        for record_id in (scope.get("record_ids") or [])
        if str(record_id).strip()
    }
    if scope_record_ids:
        return bool(scope_record_ids & set(item_ids))

    return True


def _deliver_feed_push_event(
    *,
    subscription_id: str,
    push_config: Dict[str, Any],
    payload: Dict[str, Any],
) -> None:
    detail_type = str(push_config.get("detail_type") or "feed.update")
    endpoint = str(push_config.get("endpoint") or "").strip()
    event_bus = str(push_config.get("event_bus") or "").strip()

    if endpoint.startswith("arn:aws:events:"):
        event_bus = endpoint.split(":event-bus/")[-1] if ":event-bus/" in endpoint else endpoint

    if event_bus or endpoint.startswith("arn:aws:events:"):
        _get_eb().put_events(
            Entries=[
                {
                    "Source": "enceladus.feed",
                    "DetailType": detail_type,
                    "Detail": json.dumps(payload, separators=(",", ":"), sort_keys=True),
                    "EventBusName": event_bus or FEED_PUSH_DEFAULT_EVENT_BUS,
                }
            ]
        )
        return

    if endpoint.startswith("http://") or endpoint.startswith("https://"):
        req_headers = {"Content-Type": "application/json"}
        token = str(push_config.get("token") or "").strip()
        if token:
            req_headers["Authorization"] = f"Bearer {token}"
        user_headers = push_config.get("headers") or {}
        if isinstance(user_headers, dict):
            req_headers.update({str(k): str(v) for k, v in user_headers.items() if str(k).strip()})
        request = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers=req_headers,
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=FEED_PUSH_HTTP_TIMEOUT_SECONDS) as resp:
            _ = resp.read()
        return

    logger.warning("Push subscription %s has unsupported endpoint/event_bus config", subscription_id)


def _publish_feed_push_updates(
    *,
    project_id: str,
    coordination_request_id: str,
    state: str,
    summary: str,
    item_ids: Sequence[str],
) -> None:
    if not item_ids:
        return
    if not _feed_subscriptions_enabled():
        return

    try:
        now = _now_z()
        ddb = _get_ddb()
        expr_names = {"#state": "state"}
        expr_values = {
            ":active": _serialize("active"),
            ":push": _serialize("push"),
        }
        filter_expr = "#state = :active AND delivery_mode = :push"
        last_key = None
        delivered = 0

        while True:
            kwargs: Dict[str, Any] = {
                "TableName": FEED_SUBSCRIPTIONS_TABLE,
                "FilterExpression": filter_expr,
                "ExpressionAttributeNames": expr_names,
                "ExpressionAttributeValues": expr_values,
            }
            if last_key:
                kwargs["ExclusiveStartKey"] = last_key
            page = ddb.scan(**kwargs)
            for raw_item in page.get("Items", []):
                sub = _deserialize(raw_item)
                if not _subscription_scope_matches(
                    sub,
                    project_id=project_id,
                    item_ids=item_ids,
                    coordination_request_id=coordination_request_id,
                ):
                    continue

                push_config = _safe_json_dict(sub.get("push_config_json"))
                payload = {
                    "subscription_id": sub.get("subscription_id"),
                    "project_id": project_id,
                    "coordination_request_id": coordination_request_id,
                    "state": state,
                    "summary": summary,
                    "items_modified": list(item_ids),
                    "delivered_at": now,
                }
                try:
                    _deliver_feed_push_event(
                        subscription_id=str(sub.get("subscription_id") or ""),
                        push_config=push_config,
                        payload=payload,
                    )
                    delivered += 1
                except Exception as exc:
                    logger.warning(
                        "Failed delivering push update for subscription=%s: %s",
                        sub.get("subscription_id"),
                        exc,
                    )
            last_key = page.get("LastEvaluatedKey")
            if not last_key:
                break

        if delivered:
            logger.info(
                "[INFO] Delivered feed push updates for coordination=%s subscriptions=%d items=%d",
                coordination_request_id,
                delivered,
                len(item_ids),
            )
    except Exception as exc:
        logger.warning("Skipping feed push publish due to subscription lookup error: %s", exc)


def _cancel_coordination_linked_subscriptions(
    coordination_request_id: str,
    *,
    terminal_state: str,
) -> int:
    if not coordination_request_id:
        return 0
    if not _feed_subscriptions_enabled():
        return 0

    ddb = _get_ddb()
    now = _now_z()
    cancelled = 0
    expr_names = {"#state": "state"}
    expr_values = {
        ":rid": _serialize(coordination_request_id),
        ":active": _serialize("active"),
    }
    filter_expr = "coordination_request_id = :rid AND #state = :active"
    last_key = None

    while True:
        kwargs: Dict[str, Any] = {
            "TableName": FEED_SUBSCRIPTIONS_TABLE,
            "FilterExpression": filter_expr,
            "ExpressionAttributeNames": expr_names,
            "ExpressionAttributeValues": expr_values,
        }
        if last_key:
            kwargs["ExclusiveStartKey"] = last_key
        page = ddb.scan(**kwargs)
        for raw_item in page.get("Items", []):
            sub = _deserialize(raw_item)
            sub_id = str(sub.get("subscription_id") or "")
            if not sub_id:
                continue
            try:
                ddb.update_item(
                    TableName=FEED_SUBSCRIPTIONS_TABLE,
                    Key={"subscription_id": _serialize(sub_id)},
                    ConditionExpression="attribute_exists(subscription_id) AND #state = :active",
                    UpdateExpression=(
                        "SET #state = :cancelled, cancelled_at = :ts, updated_at = :ts, "
                        "cancelled_reason = :reason"
                    ),
                    ExpressionAttributeNames={"#state": "state"},
                    ExpressionAttributeValues={
                        ":active": _serialize("active"),
                        ":cancelled": _serialize("cancelled"),
                        ":ts": _serialize(now),
                        ":reason": _serialize(
                            f"coordination_terminal:{terminal_state}:{coordination_request_id}"
                        ),
                    },
                )
                cancelled += 1
            except ddb.exceptions.ConditionalCheckFailedException:
                continue
            except Exception as exc:
                logger.warning("Failed cancelling subscription %s: %s", sub_id, exc)
        last_key = page.get("LastEvaluatedKey")
        if not last_key:
            break

    if cancelled:
        logger.info(
            "[INFO] Auto-cancelled %d feed subscriptions for coordination=%s state=%s",
            cancelled,
            coordination_request_id,
            terminal_state,
        )
    return cancelled


# ---------------------------------------------------------------------------
# v0.3 Multi-provider callback adapters
# ---------------------------------------------------------------------------


def _normalize_callback_body(body: Dict[str, Any], provider: str) -> Dict[str, Any]:
    """Normalize provider-specific callback payload into canonical v0.3 schema.

    Each provider may send completion events in different formats. This
    adapter normalizes them into the standard callback contract:
        {state, dispatch_id, summary, execution_id, provider, details, feed_updates}
    """
    if provider == "claude_agent_sdk":
        return _normalize_claude_sdk_callback(body)
    elif provider == "openai_codex":
        return _normalize_codex_callback(body)
    elif provider == "aws_native":
        return _normalize_aws_native_callback(body)
    elif provider == "aws_bedrock_agent":
        return _normalize_bedrock_agent_callback(body)
    # Fallback: treat as already-normalized generic callback
    return body


def _normalize_claude_sdk_callback(body: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize Claude Agent SDK completion event.

    Claude Agent SDK callbacks may arrive as structured completion events
    with fields: result, session_id, model, usage, stop_reason, output.
    """
    normalized: Dict[str, Any] = {
        "provider": "claude_agent_sdk",
    }

    # Map SDK completion status to coordination state
    stop_reason = str(body.get("stop_reason") or body.get("status") or "").lower()
    if stop_reason in ("end_turn", "tool_use", "completed", "succeeded"):
        normalized["state"] = "succeeded"
    elif stop_reason in ("max_tokens", "timeout", "error", "failed"):
        normalized["state"] = "failed"
    elif stop_reason in ("cancelled", "canceled"):
        normalized["state"] = "cancelled"
    else:
        # If 'state' is passed directly (generic callback), use it
        raw_state = str(body.get("state") or "").strip().lower()
        if raw_state in _VALID_TERMINAL_STATES:
            normalized["state"] = raw_state
        else:
            normalized["state"] = "failed"

    normalized["dispatch_id"] = str(body.get("dispatch_id") or "")
    normalized["execution_id"] = str(
        body.get("execution_id") or body.get("session_id") or ""
    )

    # Build summary from SDK output
    sdk_output = body.get("output") or body.get("result")
    if isinstance(sdk_output, str):
        normalized["summary"] = sdk_output[:2000]
    elif isinstance(sdk_output, dict):
        normalized["summary"] = str(sdk_output.get("summary") or sdk_output.get("text") or "")[:2000]
    else:
        normalized["summary"] = str(body.get("summary") or "")[:2000]

    # Preserve SDK-specific details
    details: Dict[str, Any] = {}
    for sdk_field in (
        "model",
        "usage",
        "stop_reason",
        "session_id",
        "fork_from_session_id",
        "permission_mode",
        "interface_mode",
        "allowed_tools",
        "allowed_raw_tools",
    ):
        if body.get(sdk_field) is not None:
            details[sdk_field] = body[sdk_field]
    if body.get("details") and isinstance(body["details"], dict):
        details.update(body["details"])
    normalized["details"] = details

    normalized["feed_updates"] = body.get("feed_updates") or {}

    return normalized


def _parse_anthropic_batch_results_jsonl(results_jsonl: str) -> List[Dict[str, Any]]:
    """Parse Anthropic batch results JSONL into a list of objects."""
    parsed: List[Dict[str, Any]] = []
    for line_no, line in enumerate(str(results_jsonl or "").splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSONL at line {line_no}: {exc.msg}") from exc
        if not isinstance(payload, dict):
            raise ValueError(f"Invalid JSONL at line {line_no}: expected object")
        parsed.append(payload)
    return parsed


def _normalize_anthropic_batch_result_item(
    item: Dict[str, Any],
    *,
    default_model: str = "",
    batch_id: str = "",
) -> Dict[str, Any]:
    """Normalize one Anthropic batch result line into callback schema."""
    if not isinstance(item, dict):
        raise ValueError("Batch result item must be an object")

    dispatch_id = str(item.get("custom_id") or item.get("dispatch_id") or "").strip()
    raw_result = item.get("result")
    result_obj = raw_result if isinstance(raw_result, dict) else {}
    result_type = str(
        result_obj.get("type")
        or item.get("type")
        or item.get("status")
        or ""
    ).strip().lower()

    message_payload = (
        result_obj.get("message")
        if isinstance(result_obj.get("message"), dict)
        else (item.get("message") if isinstance(item.get("message"), dict) else {})
    )
    error_payload = (
        result_obj.get("error")
        if isinstance(result_obj.get("error"), dict)
        else (item.get("error") if isinstance(item.get("error"), dict) else {})
    )

    if result_type in {"succeeded", "completed", "success"}:
        state = "succeeded"
    elif result_type in {"cancelled", "canceled"}:
        state = "cancelled"
    else:
        state = "failed"

    execution_id = str(
        (
            message_payload.get("id")
            if isinstance(message_payload, dict)
            else ""
        )
        or result_obj.get("id")
        or item.get("id")
        or (f"{batch_id}:{dispatch_id}" if (batch_id and dispatch_id) else "")
    ).strip()

    summary = ""
    if state == "succeeded" and isinstance(message_payload, dict):
        summary = _extract_claude_text_response(message_payload)
    elif error_payload:
        error_type = str(error_payload.get("type") or "batch_error").strip()
        error_message = str(error_payload.get("message") or "Anthropic batch item failed").strip()
        summary = f"{error_type}: {error_message}"
    if not summary:
        summary = (
            f"Anthropic batch item {result_type}"
            if result_type
            else "Anthropic batch item failed"
        )

    details: Dict[str, Any] = {
        "batch_result_type": result_type or "unknown",
    }
    if batch_id:
        details["batch_id"] = batch_id

    if isinstance(message_payload, dict):
        usage = message_payload.get("usage")
        if isinstance(usage, dict):
            details["usage"] = usage
        resolved_model = str(message_payload.get("model") or default_model or "").strip()
        if resolved_model:
            details["model"] = resolved_model
        stop_reason = str(message_payload.get("stop_reason") or "").strip()
        if stop_reason:
            details["stop_reason"] = stop_reason
        thinking_summary = _extract_claude_thinking_response(message_payload)
        if thinking_summary:
            details["thinking_summary"] = thinking_summary

    if error_payload:
        details["error_type"] = str(error_payload.get("type") or "").strip()
        details["error_message"] = str(error_payload.get("message") or "").strip()

    normalized_feed_updates = item.get("feed_updates")
    if not isinstance(normalized_feed_updates, dict):
        normalized_feed_updates = {}

    return {
        "provider": "claude_agent_sdk",
        "state": state,
        "dispatch_id": dispatch_id,
        "summary": summary[:2000],
        "execution_id": execution_id,
        "details": details,
        "feed_updates": normalized_feed_updates,
    }


def _classify_batch_aggregate_state(metrics: Dict[str, Any]) -> str:
    succeeded = int(metrics.get("succeeded_count") or 0)
    failed = int(metrics.get("failed_count") or 0)
    cancelled = int(metrics.get("cancelled_count") or 0)
    processed = int(metrics.get("processed_count") or 0)

    if processed == 0:
        return "failed"
    if failed > 0 and succeeded > 0:
        return "partial"
    if failed > 0 and succeeded == 0 and cancelled == 0:
        return "failed"
    if cancelled > 0 and succeeded == 0 and failed == 0:
        return "cancelled"
    if failed == 0 and cancelled == 0:
        return "succeeded"
    return "partial"


def _normalize_codex_callback(body: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize OpenAI Codex completion event.

    Codex callbacks may arrive from SSM command output or from Codex App
    Server JSON-RPC responses with fields: thread_id, turn_id, turn_status,
    completed_at, output.
    """
    normalized: Dict[str, Any] = {
        "provider": "openai_codex",
    }

    # Map Codex turn status to coordination state
    turn_status = str(body.get("turn_status") or body.get("status") or "").lower()
    if turn_status in ("completed", "succeeded", "success"):
        normalized["state"] = "succeeded"
    elif turn_status in ("failed", "error", "errored"):
        normalized["state"] = "failed"
    elif turn_status in ("cancelled", "canceled", "stopped"):
        normalized["state"] = "cancelled"
    else:
        raw_state = str(body.get("state") or "").strip().lower()
        if raw_state in _VALID_TERMINAL_STATES:
            normalized["state"] = raw_state
        else:
            normalized["state"] = "failed"

    normalized["dispatch_id"] = str(body.get("dispatch_id") or "")
    normalized["execution_id"] = str(
        body.get("execution_id") or body.get("thread_id") or ""
    )
    normalized["summary"] = str(body.get("summary") or body.get("output") or "")[:2000]

    details: Dict[str, Any] = {}
    for codex_field in (
        "provider_session_id",
        "thread_id",
        "turn_id",
        "turn_status",
        "completed_at",
        "model",
    ):
        if body.get(codex_field) is not None:
            details[codex_field] = body[codex_field]
    if body.get("details") and isinstance(body["details"], dict):
        details.update(body["details"])
    normalized["details"] = details

    normalized["feed_updates"] = body.get("feed_updates") or {}

    return normalized


def _update_provider_session_from_callback(
    request: Dict[str, Any],
    *,
    provider: str,
    execution_id: str,
    details: Dict[str, Any],
) -> None:
    existing = dict(request.get("provider_session") or {})
    merged = dict(existing)
    merged["provider"] = provider

    if execution_id:
        merged["execution_id"] = execution_id

    if provider == "openai_codex":
        for field in (
            "provider_session_id",
            "thread_id",
            "turn_id",
            "turn_status",
            "completed_at",
            "model",
        ):
            value = details.get(field)
            if value is not None and value != "":
                merged[field] = value
    elif provider == "claude_agent_sdk":
        for field in (
            "session_id",
            "fork_from_session_id",
            "permission_mode",
            "interface_mode",
            "allowed_tools",
            "allowed_raw_tools",
            "completed_at",
            "model",
        ):
            value = details.get(field)
            if value is not None and value != "":
                merged[field] = value

    request["provider_session"] = merged


def _normalize_aws_native_callback(body: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize AWS-native callback (EventBridge event or SQS message).

    AWS-native callbacks come from Step Functions, Lambda, or CodeBuild
    completion events. The detail payload may include status, output,
    execution_arn, and state_machine fields.
    """
    normalized: Dict[str, Any] = {
        "provider": "aws_native",
    }

    # EventBridge detail may nest the actual payload
    detail = body.get("detail") if isinstance(body.get("detail"), dict) else body

    status = str(detail.get("status") or detail.get("state") or "").lower()
    if status in ("succeeded", "completed", "success"):
        normalized["state"] = "succeeded"
    elif status in ("failed", "aborted", "timed_out", "timeout"):
        normalized["state"] = "failed"
    elif status in ("cancelled", "canceled"):
        normalized["state"] = "cancelled"
    else:
        raw_state = str(body.get("state") or "").strip().lower()
        if raw_state in _VALID_TERMINAL_STATES:
            normalized["state"] = raw_state
        else:
            normalized["state"] = "failed"

    normalized["dispatch_id"] = str(
        detail.get("dispatch_id") or body.get("dispatch_id") or ""
    )
    normalized["execution_id"] = str(
        detail.get("execution_id")
        or detail.get("executionArn")
        or detail.get("command_id")
        or ""
    )
    normalized["summary"] = str(
        detail.get("summary") or detail.get("output") or detail.get("cause") or ""
    )[:2000]

    details: Dict[str, Any] = {}
    for aws_field in ("executionArn", "stateMachineArn", "command_id", "build_id",
                       "build_status", "source", "detail-type"):
        val = body.get(aws_field) or detail.get(aws_field)
        if val is not None:
            details[aws_field] = val
    if detail.get("details") and isinstance(detail["details"], dict):
        details.update(detail["details"])
    normalized["details"] = details

    normalized["feed_updates"] = detail.get("feed_updates") or body.get("feed_updates") or {}

    return normalized


def _normalize_bedrock_agent_callback(body: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize Bedrock agent callback with GitHub merge evidence (ENC-TSK-958).

    Bedrock agent callbacks may include GitHub-specific evidence fields when
    the agent performed code operations: commit_sha, pr_number, pr_url,
    branch_name, and structured merge_evidence.
    """
    normalized: Dict[str, Any] = {
        "provider": "aws_bedrock_agent",
    }

    # State normalization
    raw_state = str(body.get("state") or body.get("status") or "").strip().lower()
    if raw_state in ("succeeded", "completed", "success"):
        normalized["state"] = "succeeded"
    elif raw_state in ("failed", "error"):
        normalized["state"] = "failed"
    elif raw_state in ("cancelled", "canceled"):
        normalized["state"] = "cancelled"
    else:
        normalized["state"] = raw_state if raw_state else "failed"

    normalized["dispatch_id"] = str(body.get("dispatch_id") or "")
    normalized["execution_id"] = str(
        body.get("execution_id") or body.get("agent_session_id") or ""
    )
    normalized["summary"] = str(body.get("summary") or "")[:2000]

    # GitHub evidence fields (ENC-TSK-958)
    details: Dict[str, Any] = {}
    for gh_field in ("commit_sha", "pr_number", "pr_url", "branch_name",
                     "merge_commit_sha", "cai_id", "cci_id"):
        val = body.get(gh_field)
        if val is not None:
            details[gh_field] = val

    merge_evidence = body.get("merge_evidence")
    if isinstance(merge_evidence, dict):
        details["merge_evidence"] = merge_evidence

    if body.get("details") and isinstance(body["details"], dict):
        details.update(body["details"])
    normalized["details"] = details

    # Warn if code-producing dispatch lacks GitHub evidence
    if normalized["state"] == "succeeded" and not details.get("commit_sha"):
        logger.warning(
            "[CALLBACK] Bedrock succeeded callback without commit_sha for dispatch=%s",
            normalized["dispatch_id"],
        )

    normalized["feed_updates"] = body.get("feed_updates") or {}
    return normalized


# ---------------------------------------------------------------------------
# v0.3 Dispatch-level plan status tracking
# ---------------------------------------------------------------------------


def _compute_plan_status(request: Dict[str, Any]) -> Dict[str, Any]:
    """Compute plan-level status from individual dispatch outcomes.

    For requests with a dispatch_plan, each dispatch can independently reach
    a terminal state. This returns a summary of completion progress.
    """
    dispatch_plan = request.get("dispatch_plan") or {}
    dispatches = dispatch_plan.get("dispatches") or []

    if not dispatches:
        # Legacy single-dispatch request — derive from request state
        state = request.get("state", "")
        if state in _VALID_TERMINAL_STATES:
            return {"completed": 1, "pending": 0, "failed": 1 if state == "failed" else 0, "total": 1}
        return {"completed": 0, "pending": 1, "failed": 0, "total": 1}

    dispatch_outcomes = request.get("dispatch_outcomes") or {}
    completed = 0
    failed = 0
    pending = 0

    for d in dispatches:
        did = d.get("dispatch_id", "")
        outcome = dispatch_outcomes.get(did, {})
        d_state = outcome.get("state", "pending")
        if d_state == "succeeded":
            completed += 1
        elif d_state == "failed":
            failed += 1
            completed += 1  # failed is terminal, counts as "done"
        elif d_state == "cancelled":
            completed += 1
        else:
            pending += 1

    return {
        "completed": completed,
        "pending": pending,
        "failed": failed,
        "total": len(dispatches),
    }


def _update_dispatch_outcome(
    request: Dict[str, Any],
    dispatch_id: str,
    state: str,
    summary: str,
    execution_id: str,
    provider: str,
    details: Dict[str, Any],
) -> Dict[str, Any]:
    """Record a dispatch-level outcome within the request.

    For multi-dispatch plans, each dispatch reports independently.
    Returns the updated request.
    """
    outcomes = dict(request.get("dispatch_outcomes") or {})
    outcomes[dispatch_id] = {
        "state": state,
        "summary": summary[:2000],
        "execution_id": execution_id,
        "provider": provider,
        "details": details,
        "completed_at": _now_z(),
    }
    request["dispatch_outcomes"] = outcomes
    return request


def _evaluate_plan_terminal_state(request: Dict[str, Any]) -> Optional[str]:
    """Determine if all dispatches have completed and what the overall state should be.

    Returns the terminal state string if the plan is complete, or None if
    dispatches are still pending.
    """
    plan_status = _compute_plan_status(request)
    if plan_status["pending"] > 0:
        return None

    if plan_status["failed"] == 0:
        return "succeeded"

    rollback_policy = (request.get("dispatch_plan") or {}).get("rollback_policy") or {}
    on_partial = rollback_policy.get("on_partial_failure", "continue")

    if plan_status["failed"] == plan_status["total"]:
        return "failed"

    # Partial failure — depends on policy
    if on_partial == "halt_remaining":
        return "failed"
    elif on_partial == "rollback_completed":
        return "failed"
    else:
        # "continue" — if any succeeded, the plan succeeded with partial failures
        return "succeeded" if (plan_status["completed"] - plan_status["failed"]) > 0 else "failed"


# ---------------------------------------------------------------------------
# ENC-FTR-052: Lesson Constitutional Scoring & Governance Handshake
# ---------------------------------------------------------------------------

# Pillar weights — human_protection has highest weight (non-negotiable)
_LESSON_PILLAR_WEIGHTS = {
    "efficiency": 0.25,
    "human_protection": 0.30,
    "intention": 0.20,
    "alignment": 0.25,
}

# Vibe board anchor words with weights (the philosophical loss function)
_VIBE_BOARD_ANCHORS = {
    "convergence": 0.12, "will": 0.10, "flow": 0.10, "play": 0.08,
    "surrender": 0.10, "force": 0.08, "balance": 0.12, "love": 0.10,
    "resonance": 0.12, "telemetry": 0.08,
}

# Lesson status transition gates
_LESSON_TRANSITION_GATES = {
    "proposed": {"min_evidence_chain": 1},
    "accepted": {"min_pillar_composite": 0.4, "min_resonance": 0.3, "min_all_pillars": 0.01, "min_human_protection": 0.3},
    "active": {"min_pillar_composite": 0.6, "min_resonance": 0.5, "min_confidence": 0.6, "min_evidence_chain": 2},
}

# Self-governance gate — must ALL be true for a lesson to propose governance amendments
_SELF_GOVERNANCE_GATE = {
    "required_status": "active",
    "min_confidence": 0.8,
    "min_resonance": 0.7,
    "min_human_protection": 0.5,
    "min_evidence_chain": 3,
}


def _compute_lesson_pillar_composite(pillar_scores: Dict[str, float]) -> float:
    """Compute weighted pillar composite from four-pillar scores (ENC-FTR-052 AC6).

    Returns composite in [0.0, 1.0].
    """
    composite = 0.0
    for pillar, weight in _LESSON_PILLAR_WEIGHTS.items():
        score = max(0.0, min(1.0, float(pillar_scores.get(pillar, 0.0))))
        composite += weight * score
    return round(composite, 4)


def _compute_resonance_score(pillar_scores: Dict[str, float], anchor_alignments: Optional[Dict[str, float]] = None) -> float:
    """Compute vibe board resonance score with anti-pattern penalties (ENC-FTR-052 AC7).

    If anchor_alignments is provided, it maps each vibe board word to a [0,1] alignment.
    If not provided, derives from pillar scores as a reasonable approximation.

    Returns resonance_score in [0.0, 1.0].
    """
    if anchor_alignments:
        # Direct computation from provided alignments
        raw = 0.0
        for word, weight in _VIBE_BOARD_ANCHORS.items():
            raw += weight * max(0.0, min(1.0, float(anchor_alignments.get(word, 0.0))))
    else:
        # Derive from pillar scores as approximation
        eff = float(pillar_scores.get("efficiency", 0.0))
        hp = float(pillar_scores.get("human_protection", 0.0))
        intent = float(pillar_scores.get("intention", 0.0))
        align = float(pillar_scores.get("alignment", 0.0))
        # Map pillars to anchor word approximations
        anchor_approx = {
            "convergence": (eff + align) / 2,
            "will": intent,
            "flow": (eff + intent) / 2,
            "play": align * 0.8,
            "surrender": hp * 0.9,
            "force": eff * 0.7,
            "balance": (eff + hp + intent + align) / 4,
            "love": hp,
            "resonance": align,
            "telemetry": (intent + eff) / 2,
        }
        raw = 0.0
        for word, weight in _VIBE_BOARD_ANCHORS.items():
            raw += weight * max(0.0, min(1.0, anchor_approx.get(word, 0.0)))
        anchor_alignments = anchor_approx

    # Anti-pattern penalties
    force_val = float(anchor_alignments.get("force", 0.0))
    surrender_val = float(anchor_alignments.get("surrender", 0.0))
    intention_val = float(anchor_alignments.get("will", 0.0))
    flow_val = float(anchor_alignments.get("flow", 0.0))
    eff_val = float(anchor_alignments.get("convergence", 0.0))  # proxy
    love_val = float(anchor_alignments.get("love", 0.0))
    convergence_val = float(anchor_alignments.get("convergence", 0.0))
    play_val = float(anchor_alignments.get("play", 0.0))

    # Force without surrender is coercion, not will
    if force_val > 0.7 and surrender_val < 0.3:
        raw *= 0.5
    # Intention without flow is rigidity, not direction
    if intention_val > 0.7 and flow_val < 0.3:
        raw *= 0.7
    # Efficiency without love is extraction, not optimization
    if float(pillar_scores.get("efficiency", 0.0)) > 0.8 and love_val < 0.2:
        raw *= 0.6
    # Convergence without play is conformity, not alignment
    if convergence_val > 0.8 and play_val < 0.2:
        raw *= 0.8

    return round(max(0.0, min(1.0, raw)), 4)


def _validate_lesson_transition_gate(
    target_status: str,
    pillar_scores: Dict[str, float],
    resonance_score: float,
    confidence: float,
    evidence_chain_length: int,
    *,
    lesson_id: str = "",
) -> Optional[Dict[str, Any]]:
    """Validate whether a lesson meets the gate requirements for a status transition.

    Returns None if gate passes, or a dict with enriched context if it fails:
    - message: human-readable error description
    - gate_status: "blocked"
    - gate_requirements: the threshold dict for target_status
    - current_values: actual values from the lesson record
    - deficit: list of dicts describing which requirements are not met
    - example_fix: how to fix the lesson to meet the gate
    - ogtm_compliance_template: OGTM four-requirement template for graph traversability
    """
    gate = _LESSON_TRANSITION_GATES.get(target_status)
    if not gate:
        return None  # No gate for this transition

    composite = _compute_lesson_pillar_composite(pillar_scores)

    current_values: Dict[str, Any] = {
        "pillar_composite": composite,
        "resonance_score": resonance_score,
        "confidence": confidence,
        "evidence_chain_length": evidence_chain_length,
        "pillar_scores": dict(pillar_scores),
    }

    deficit: list[Dict[str, Any]] = []

    if "min_evidence_chain" in gate and evidence_chain_length < gate["min_evidence_chain"]:
        deficit.append({
            "field": "evidence_chain",
            "requirement": f"min_evidence_chain >= {gate['min_evidence_chain']}",
            "current": evidence_chain_length,
            "threshold": gate["min_evidence_chain"],
        })

    if "min_pillar_composite" in gate and composite < gate["min_pillar_composite"]:
        deficit.append({
            "field": "pillar_composite",
            "requirement": f"min_pillar_composite >= {gate['min_pillar_composite']}",
            "current": composite,
            "threshold": gate["min_pillar_composite"],
        })

    if "min_resonance" in gate and resonance_score < gate["min_resonance"]:
        deficit.append({
            "field": "resonance_score",
            "requirement": f"min_resonance >= {gate['min_resonance']}",
            "current": resonance_score,
            "threshold": gate["min_resonance"],
        })

    if "min_confidence" in gate and confidence < gate["min_confidence"]:
        deficit.append({
            "field": "confidence",
            "requirement": f"min_confidence >= {gate['min_confidence']}",
            "current": confidence,
            "threshold": gate["min_confidence"],
        })

    if "min_human_protection" in gate:
        hp = float(pillar_scores.get("human_protection", 0.0))
        if hp < gate["min_human_protection"]:
            deficit.append({
                "field": "pillar_scores.human_protection",
                "requirement": f"min_human_protection >= {gate['min_human_protection']}",
                "current": hp,
                "threshold": gate["min_human_protection"],
            })

    if "min_all_pillars" in gate:
        for p_name, p_val in pillar_scores.items():
            if float(p_val) < gate["min_all_pillars"]:
                deficit.append({
                    "field": f"pillar_scores.{p_name}",
                    "requirement": f"min_all_pillars >= {gate['min_all_pillars']}",
                    "current": float(p_val),
                    "threshold": gate["min_all_pillars"],
                })

    if not deficit:
        return None

    deficit_descriptions = [
        f"{d['field']} ({d['current']}) < {d['threshold']}" for d in deficit
    ]

    # Determine which field is the most impactful to fix first
    first_deficit = deficit[0]
    example_field = first_deficit["field"]
    example_value = first_deficit["threshold"]
    if example_field == "evidence_chain":
        example_fix_args: Dict[str, Any] = {
            "record_id": lesson_id,
            "field": "evidence_chain",
            "value": "[append additional evidence entries]",
        }
    elif example_field.startswith("pillar_scores."):
        pillar_name = example_field.split(".", 1)[1]
        example_fix_args = {
            "record_id": lesson_id,
            "field": "pillar_scores",
            "value": {pillar_name: example_value},
        }
    else:
        example_fix_args = {
            "record_id": lesson_id,
            "field": example_field,
            "value": example_value,
        }

    return {
        "message": (
            f"Lesson does not meet gate requirements for '{target_status}': "
            f"{', '.join(deficit_descriptions)}"
        ),
        "gate_status": "blocked",
        "gate_requirements": dict(gate),
        "current_values": current_values,
        "deficit": deficit,
        "example_fix": {
            "tool": "tracker.set",
            "arguments": example_fix_args,
        },
        "ogtm_compliance_template": {
            "ogtm_requirements": [
                "1. _reconcile_edges() handler in backend/lambda/graph_sync/lambda_function.py",
                "2. RELATIONSHIP_TYPE_TO_EDGE_LABEL entry in graph_sync",
                "3. _ALLOWED_EDGE_TYPES entry in graph_query_api",
                "4. Live E2E validation via tracker.graphsearch confirming traversability",
            ],
            "evidence_template": {
                "ogtm_criteria_1": "graph_sync handler added for <edge_type>",
                "ogtm_criteria_2": "RELATIONSHIP_TYPE_TO_EDGE_LABEL mapping added",
                "ogtm_criteria_3": "_ALLOWED_EDGE_TYPES registration confirmed",
                "ogtm_criteria_4": "tracker.graphsearch returns nonzero edges",
            },
        },
    }


def _validate_self_governance_gate(
    status: str,
    confidence: float,
    resonance_score: float,
    pillar_scores: Dict[str, float],
    evidence_chain_length: int,
) -> Optional[str]:
    """Validate whether a lesson qualifies for self-governance (proposing amendments).

    Returns None if qualified, or an error message if not.
    """
    gate = _SELF_GOVERNANCE_GATE
    if status != gate["required_status"]:
        return f"Lesson must be '{gate['required_status']}' to propose amendments, currently '{status}'."
    if confidence < gate["min_confidence"]:
        return f"Confidence {confidence:.2f} below self-governance minimum {gate['min_confidence']}."
    if resonance_score < gate["min_resonance"]:
        return f"Resonance {resonance_score:.2f} below self-governance minimum {gate['min_resonance']}."
    hp = float(pillar_scores.get("human_protection", 0.0))
    if hp < gate["min_human_protection"]:
        return f"human_protection {hp:.2f} below self-governance minimum {gate['min_human_protection']}."
    if evidence_chain_length < gate["min_evidence_chain"]:
        return f"Evidence chain ({evidence_chain_length}) below self-governance minimum {gate['min_evidence_chain']}."
    return None


# ---------------------------------------------------------------------------
# v0.3 EventBridge / SQS callback emit helpers
# ---------------------------------------------------------------------------


def _emit_callback_event(request: Dict[str, Any], callback_body: Dict[str, Any]) -> None:
    """Emit an EventBridge event for callback observability.

    Published on every callback receipt so downstream systems can react
    to coordination completion events.
    """
    try:
        eb = _get_eb()
        eb.put_events(
            Entries=[
                {
                    "Source": CALLBACK_EVENT_SOURCE,
                    "DetailType": CALLBACK_EVENT_DETAIL_TYPE,
                    "EventBusName": CALLBACK_EVENTBRIDGE_BUS,
                    "Detail": json.dumps({
                        "request_id": request["request_id"],
                        "project_id": request.get("project_id"),
                        "state": callback_body.get("state"),
                        "dispatch_id": callback_body.get("dispatch_id"),
                        "provider": callback_body.get("provider"),
                        "execution_id": callback_body.get("execution_id"),
                        "summary": (callback_body.get("summary") or "")[:500],
                        "plan_status": _compute_plan_status(request),
                        "timestamp": _now_z(),
                    }),
                }
            ]
        )
    except Exception as exc:
        logger.warning("Failed emitting callback EventBridge event: %s", exc)


# ---------------------------------------------------------------------------
# Route handlers
# ---------------------------------------------------------------------------


def _mcp_jsonrpc_response(request_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
    return _response(
        200,
        {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": result,
        },
    )


def _mcp_jsonrpc_error(
    request_id: Any,
    *,
    code: int,
    message: str,
    data: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    body: Dict[str, Any] = {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {
            "code": code,
            "message": message,
        },
    }
    if data:
        body["error"]["data"] = data
    return _response(200, body)


def _mcp_to_plain(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, list):
        return [_mcp_to_plain(item) for item in value]
    if isinstance(value, tuple):
        return [_mcp_to_plain(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _mcp_to_plain(v) for k, v in value.items()}
    if dataclasses.is_dataclass(value):
        return {str(k): _mcp_to_plain(v) for k, v in dataclasses.asdict(value).items()}
    model_dump = getattr(value, "model_dump", None)
    if callable(model_dump):
        return _mcp_to_plain(model_dump(exclude_none=True))
    to_dict = getattr(value, "dict", None)
    if callable(to_dict):
        return _mcp_to_plain(to_dict())
    return str(value)


def _mcp_mime_type_for_uri(uri: str) -> str:
    uri_text = str(uri or "").strip()
    if uri_text.endswith(".json"):
        return "application/json"
    if uri_text.startswith("governance://") or uri_text.startswith("projects://reference/"):
        return "text/markdown"
    return "text/plain"


def _run_async(coro: Any) -> Any:
    try:
        return asyncio.run(coro)
    except RuntimeError:
        # Defensive fallback for runtimes that already have an active loop.
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(coro)
        finally:
            loop.close()


def _dispatch_mcp_jsonrpc_method(method: str, params: Dict[str, Any]) -> Dict[str, Any]:
    method_name = str(method or "").strip()
    params = params if isinstance(params, dict) else {}
    module = _load_mcp_server_module()

    if method_name == "initialize":
        server_info: Dict[str, Any] = {
            "name": "enceladus",
            "version": "0.4.1",
        }
        # ENC-TSK-T63-0A: `instructions` is a top-level member of the MCP initialize result.
        # Clients do not read it inside serverInfo, so it is never nested there.
        instructions = ""
        try:
            from mcp_integration import _get_defer_loading_policy_summary

            policy = _get_defer_loading_policy_summary(
                deferred_tool_count=len(_ENCELADUS_ALLOWED_RAW_TOOLS),
            )
            instructions = str(policy.get("server_instructions") or "").strip()
        except Exception as exc:
            logger.warning("MCP initialize: defer-loading server instructions unavailable: %s", exc)
        result: Dict[str, Any] = {
            "protocolVersion": "2024-11-05",
            "serverInfo": server_info,
            "capabilities": {
                "tools": {"listChanged": False},
                "resources": {"subscribe": False, "listChanged": False},
            },
        }
        if instructions:
            result["instructions"] = instructions
        return result

    if method_name in {"initialized", "notifications/initialized", "ping"}:
        return {}

    _CODE_MODE_TOOLS = {"search", "coordination", "get_compact_context", "execute", "connection_health"}
    _INTERFACE_MODE = _ENCELADUS_DEFAULT_INTERFACE_MODE

    if method_name in {"tools/list", "list_tools"}:
        payload = _run_async(module.list_tools())
        tools = _mcp_to_plain(payload or [])
        if _INTERFACE_MODE == "code":
            tools = [t for t in tools if isinstance(t, dict) and t.get("name") in _CODE_MODE_TOOLS]
        return {"tools": tools}

    if method_name in {"tools/call", "call_tool"}:
        tool_name = str(params.get("name") or "").strip()
        if not tool_name:
            raise ValueError("tools/call requires params.name")
        if _INTERFACE_MODE == "code" and tool_name not in _CODE_MODE_TOOLS:
            raise ValueError(
                f"Tool '{tool_name}' is not available in code mode. "
                f"Available: {', '.join(sorted(_CODE_MODE_TOOLS))}"
            )

        args = params.get("arguments")
        if args is None:
            args = {}
        if not isinstance(args, dict):
            raise ValueError("tools/call requires params.arguments to be an object")

        call_args = dict(args)
        call_args.setdefault("caller_identity", MCP_AUDIT_CALLER_IDENTITY)
        result = _run_async(module.call_tool(tool_name, call_args))
        content = _mcp_to_plain(result or [])
        is_error = any(
            isinstance(item, dict) and str(item.get("text") or "").startswith("ERROR:")
            for item in (content if isinstance(content, list) else [])
        )
        return {
            "content": content if isinstance(content, list) else [content],
            "isError": is_error,
        }

    if method_name in {"resources/list", "list_resources"}:
        payload = _run_async(module.list_resources())
        return {"resources": _mcp_to_plain(payload or [])}

    if method_name in {"resources/templates/list", "list_resource_templates"}:
        payload = _run_async(module.list_resource_templates())
        return {"resourceTemplates": _mcp_to_plain(payload or [])}

    if method_name in {"resources/read", "read_resource"}:
        uri = str(params.get("uri") or "").strip()
        if not uri:
            raise ValueError("resources/read requires params.uri")
        text = _run_async(module.read_resource(uri))
        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": _mcp_mime_type_for_uri(uri),
                    "text": str(text or ""),
                }
            ]
        }

    raise KeyError(method_name)


def _handle_mcp_http(event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    method, _ = _path_method(event)
    if method == "GET":
        return _response(
            200,
            {
                "success": True,
                "transport": "streamable_http",
                "protocol": "jsonrpc-2.0",
                "mcp_path": COORDINATION_MCP_HTTP_PATH,
                "authenticated": bool(claims),
                "methods_supported": [
                    "initialize",
                    "ping",
                    "tools/list",
                    "tools/call",
                    "resources/list",
                    "resources/templates/list",
                    "resources/read",
                ],
            },
        )

    try:
        request = _json_body(event)
    except ValueError as exc:
        return _mcp_jsonrpc_error(
            None,
            code=-32700,
            message=f"Parse error: {exc}",
        )

    request_id = request.get("id")
    method_name = request.get("method")
    params = request.get("params", {})
    jsonrpc = request.get("jsonrpc")

    if jsonrpc != "2.0" or not isinstance(method_name, str):
        return _mcp_jsonrpc_error(
            request_id,
            code=-32600,
            message="Invalid Request",
            data={"hint": "Expected JSON-RPC 2.0 object with string method"},
        )

    try:
        result = _dispatch_mcp_jsonrpc_method(method_name, params if isinstance(params, dict) else {})
        return _mcp_jsonrpc_response(request_id, result)
    except KeyError:
        return _mcp_jsonrpc_error(
            request_id,
            code=-32601,
            message=f"Method not found: {method_name}",
        )
    except ValueError as exc:
        return _mcp_jsonrpc_error(
            request_id,
            code=-32602,
            message=f"Invalid params: {exc}",
        )
    except Exception as exc:
        logger.exception("mcp http method failed: %s", method_name)
        return _mcp_jsonrpc_error(
            request_id,
            code=-32603,
            message=f"Internal error: {exc}",
        )


# ---------------------------------------------------------------------------
# ENC-FTR-041: Component Registry CRUD
# ---------------------------------------------------------------------------

_COMPONENT_CATEGORIES = frozenset({
    "lambda", "frontend", "infrastructure", "library", "workflow", "external"
})
_COMPONENT_TRANSITION_TYPES = frozenset({
    "code", "external_deploy", "documentation"
})
_LEGACY_COMPONENT_TRANSITION_TYPE_MAP = {
    "github_pr_deploy": "code",
    "lambda_deploy": "code",
    "web_deploy": "code",
    "code_only": "code",
    "data_only": "code",
    # no_code was split by authorship in DOC-157A790F9E8B. New writes must use
    # v3 values; read-time compatibility defaults governance-only rows to docs.
    "no_code": "documentation",
}
_COMPONENT_ADDRESS_CLASSES = frozenset({
    "aws_arn",
    "https_url",
    "cloudflare_resource",
    "neo4j_auradb",
    "external_manifest",
    "meta",
})
_COMPONENT_CLASSES = frozenset({"physical", "external", "meta"})
_COMPONENT_ADDRESS_CLASS_DEFAULT_TRANSITION_TYPE = {
    "aws_arn": "code",
    "https_url": "code",
    "cloudflare_resource": "external_deploy",
    "neo4j_auradb": "external_deploy",
    "external_manifest": "external_deploy",
    "meta": "documentation",
}
_COMPONENT_STATUSES = frozenset({"active", "deprecated", "archived"})
# ENC-TSK-E68 (ENC-PLN-031 Phase 3): capability-declaration fields accepted on
# components_create / components_update / components_propose. All optional
# List[str], empty-array default. Source-of-truth for the continuous deploy
# capability auditor (ENC-TSK-E69) and pre-merge guard (ENC-TSK-E70).
# ENC-TSK-J40: deploy_targets added to the same extension point -- stack names
# and function-name globs this component owns, consumed by
# tools/assert_deploy_target_coverage.py to fail closed when a component's
# declared targets are narrower than what a merge's diff actually touched.
_COMPONENT_CAPABILITY_FIELDS = (
    "required_iam_actions",
    "required_env_secrets",
    "required_apigw_routes",
    "required_cfn_resources",
    "required_lambda_env_vars",
    "deploy_targets",
)
_COMPONENT_STRICTNESS_RANK = {
    "code": 0,
    "external_deploy": 1,
    "documentation": 2,
}


def _component_strictness_rank_table() -> list[dict[str, Any]]:
    return [
        {"transition_type": name, "rank": _COMPONENT_STRICTNESS_RANK[name]}
        for name in sorted(
            _COMPONENT_TRANSITION_TYPES,
            key=lambda item: (_COMPONENT_STRICTNESS_RANK[item], item),
        )
    ]


def _component_validation_error(
    status_code: int,
    message: str,
    *,
    field: str = "",
    component_id: str = "",
    expected_type: str = "",
    allowed_values: Optional[list[str]] = None,
    example_fix: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    details: Dict[str, Any] = {}
    if field:
        details["field"] = field
    if component_id:
        details["component_id"] = component_id
    if expected_type:
        details["expected_type"] = expected_type
    if allowed_values:
        details["allowed_values"] = allowed_values
    if field == "transition_type":
        details["strictness_rank"] = _component_strictness_rank_table()
    if example_fix:
        details["example_fix"] = example_fix
    return _error(status_code, message, **details)


def _normalize_component_transition_type(value: Any) -> str:
    """Return the v3 component transition type for legacy read compatibility."""
    raw = str(value or "").strip().lower()
    if raw in _COMPONENT_TRANSITION_TYPES:
        return raw
    return _LEGACY_COMPONENT_TRANSITION_TYPE_MAP.get(raw, "")


def _component_record_with_v3_compat(record: Dict[str, Any]) -> Dict[str, Any]:
    """Expose legacy component rows through the v3 enum without mutating DDB."""
    out = dict(record)
    for field in (
        "transition_type",
        "required_transition_type",
        "requested_minimum_transition_type",
    ):
        raw = str(out.get(field) or "").strip().lower()
        mapped = _normalize_component_transition_type(raw)
        if raw and mapped and raw != mapped:
            out[f"legacy_{field}"] = raw
            out[field] = mapped
    return out


def _component_repo_dir_overlaps(left: str, right: str) -> bool:
    lval = left.rstrip("/")
    rval = right.rstrip("/")
    return lval == rval or lval.startswith(rval + "/") or rval.startswith(lval + "/")


def _scan_component_registry_claims() -> list[Dict[str, Any]]:
    ddb = _get_ddb()
    items: list[Dict[str, Any]] = []
    kwargs: Dict[str, Any] = {"TableName": COMPONENTS_TABLE}
    while True:
        resp = ddb.scan(**kwargs)
        items.extend([_ddb_to_py(i) for i in resp.get("Items", [])])
        last = resp.get("LastEvaluatedKey")
        if not last:
            break
        kwargs["ExclusiveStartKey"] = last
    return [i for i in items if not _ownership_store.is_ownership_row(i)]


def _validate_component_registry_claims(
    *,
    component_id: str,
    component_address: str = "",
    component_repo_dir: str = "",
    has_claims: bool = False,
    existing_rows: Optional[list] = None,
) -> Optional[Dict[str, Any]]:
    """Enforce I1 address injection plus I2/I3 source injection/non-overlap.

    ENC-TSK-U25-0F: ``has_claims`` says the written row carries ownership claims; the
    directory comparison (which names no repository) is skipped between two such rows.
    """
    for existing in (_scan_component_registry_claims() if existing_rows is None else existing_rows):
        existing_id = str(existing.get("component_id") or "").strip()
        if existing_id == component_id:
            continue

        existing_address = str(existing.get("component_address") or "").strip()
        if component_address and existing_address and existing_address == component_address:
            return _component_validation_error(
                409,
                (
                    "component_address must be unique across the component registry "
                    f"(conflicts with {existing_id})."
                ),
                field="component_address",
                component_id=component_id,
                expected_type="unique string",
                example_fix={"component_address": f"meta:{component_id}"},
            )

        lifecycle_status = str(existing.get("lifecycle_status") or existing.get("status") or "").strip().lower()
        if lifecycle_status == "archived":
            continue
        if has_claims and existing.get("ownership_claims"):
            continue
        existing_repo_dir = str(existing.get("component_repo_dir") or "").strip()
        if component_repo_dir and existing_repo_dir and _component_repo_dir_overlaps(existing_repo_dir, component_repo_dir):
            return _component_validation_error(
                409,
                (
                    "component_repo_dir must be unique and non-overlapping under "
                    f"the repo prefix order (conflicts with {existing_id}: {existing_repo_dir})."
                ),
                field="component_repo_dir",
                component_id=component_id,
                expected_type="repo-relative non-overlapping path",
                example_fix={"component_repo_dir": f"infrastructure/external/{component_id.removeprefix('comp-')}.yaml"},
            )
    return None


def _validate_component_hardening_fields(
    body: Dict[str, Any],
    component_id: str,
    *,
    require_all: bool,
    has_claims: Optional[bool] = None,
    existing_rows: Optional[list] = None,
) -> Tuple[Optional[Dict[str, Any]], Dict[str, str]]:
    """Validate DOC-157A790F9E8B v3 hardening fields for create/propose/update."""
    parsed: Dict[str, str] = {}
    required_fields = (
        "component_address",
        "component_repo_dir",
        "component_address_class",
        "component_class",
    )
    for field in required_fields:
        if require_all and not str(body.get(field) or "").strip():
            return (
                _component_validation_error(
                    400,
                    f"{field} is required by the v3 component registry schema.",
                    field=field,
                    component_id=component_id,
                    expected_type="string" if field in {"component_address", "component_repo_dir"} else "enum",
                    allowed_values=(
                        sorted(_COMPONENT_ADDRESS_CLASSES)
                        if field == "component_address_class"
                        else sorted(_COMPONENT_CLASSES)
                        if field == "component_class"
                        else None
                    ),
                ),
                parsed,
            )
        if field in body and (body.get(field) is None or not str(body.get(field) or "").strip()):
            return (
                _component_validation_error(
                    400,
                    f"{field} cannot be unset to null/empty.",
                    field=field,
                    component_id=component_id,
                    expected_type="string" if field in {"component_address", "component_repo_dir"} else "enum",
                ),
                parsed,
            )
        if field in body and body.get(field) is not None:
            parsed[field] = str(body.get(field) or "").strip()

    address_class = parsed.get("component_address_class", "")
    if address_class:
        address_class = address_class.lower()
        if address_class not in _COMPONENT_ADDRESS_CLASSES:
            return (
                _component_validation_error(
                    400,
                    f"Invalid component_address_class '{address_class}'. Allowed: {sorted(_COMPONENT_ADDRESS_CLASSES)}",
                    field="component_address_class",
                    component_id=component_id,
                    expected_type="enum",
                    allowed_values=sorted(_COMPONENT_ADDRESS_CLASSES),
                ),
                parsed,
            )
        parsed["component_address_class"] = address_class

    component_class = parsed.get("component_class", "")
    if component_class:
        component_class = component_class.lower()
        if component_class not in _COMPONENT_CLASSES:
            return (
                _component_validation_error(
                    400,
                    f"Invalid component_class '{component_class}'. Allowed: {sorted(_COMPONENT_CLASSES)}",
                    field="component_class",
                    component_id=component_id,
                    expected_type="enum",
                    allowed_values=sorted(_COMPONENT_CLASSES),
                ),
                parsed,
            )
        parsed["component_class"] = component_class

    address = parsed.get("component_address", "")
    repo_dir = parsed.get("component_repo_dir", "")
    if repo_dir:
        if repo_dir.startswith("/") or any(part == ".." for part in repo_dir.split("/")):
            return (
                _component_validation_error(
                    400,
                    "component_repo_dir must be a repository-relative path without '..' segments.",
                    field="component_repo_dir",
                    component_id=component_id,
                    expected_type="repo-relative path",
                ),
                parsed,
            )
        parsed["component_repo_dir"] = repo_dir.rstrip("/") if not repo_dir.startswith("meta:") else repo_dir

    if address_class and address:
        if address_class == "aws_arn" and not address.startswith("arn:aws:"):
            return (
                _component_validation_error(422, "component_address_class=aws_arn requires component_address to start with arn:aws:", field="component_address", component_id=component_id),
                parsed,
            )
        if address_class == "https_url" and not address.startswith("https://"):
            return (
                _component_validation_error(422, "component_address_class=https_url requires an https:// component_address.", field="component_address", component_id=component_id),
                parsed,
            )
        if address_class == "neo4j_auradb" and not address.startswith("neo4j+s://"):
            return (
                _component_validation_error(422, "component_address_class=neo4j_auradb requires a neo4j+s:// component_address.", field="component_address", component_id=component_id),
                parsed,
            )
        if address_class == "meta" and address != f"meta:{component_id}":
            return (
                _component_validation_error(422, "component_address_class=meta requires component_address=meta:{component_id}.", field="component_address", component_id=component_id, example_fix={"component_address": f"meta:{component_id}"}),
                parsed,
            )

    if component_class or address_class:
        if (component_class == "meta") != (address_class == "meta"):
            return (
                _component_validation_error(
                    422,
                    "component_class=meta and component_address_class=meta must be used together.",
                    field="component_class",
                    component_id=component_id,
                    expected_type="compatible enum pair",
                ),
                parsed,
            )
        if component_class == "external" and address_class == "aws_arn":
            return (
                _component_validation_error(
                    422,
                    "component_class=external cannot use component_address_class=aws_arn.",
                    field="component_address_class",
                    component_id=component_id,
                    expected_type="compatible enum pair",
                ),
                parsed,
            )

    if component_class == "meta" and repo_dir and repo_dir != f"meta:{component_id}":
        return (
            _component_validation_error(
                422,
                "component_class=meta requires component_repo_dir=meta:{component_id}.",
                field="component_repo_dir",
                component_id=component_id,
                example_fix={"component_repo_dir": f"meta:{component_id}"},
            ),
            parsed,
        )

    required_type = str(body.get("required_transition_type") or body.get("requested_minimum_transition_type") or "").strip().lower()
    if address_class == "aws_arn" and required_type == "external_deploy":
        return (
            _component_validation_error(
                422,
                "component_address_class=aws_arn must not combine with required_transition_type=external_deploy; AWS-owned resources transition via code.",
                field="required_transition_type",
                component_id=component_id,
                expected_type="compatible enum pair",
                allowed_values=sorted(_COMPONENT_TRANSITION_TYPES - {"external_deploy"}),
            ),
            parsed,
        )

    if address or repo_dir:
        conflict = _validate_component_registry_claims(
            component_id=component_id,
            component_address=address,
            component_repo_dir=parsed.get("component_repo_dir", repo_dir),
            has_claims=bool(body.get("ownership_claims")) if has_claims is None else has_claims,
            existing_rows=existing_rows,
        )
        if conflict:
            return conflict, parsed

    return None, parsed

# Checkout-assistant key — allows updating transition_type without Cognito session
CHECKOUT_ASSISTANT_KEY = os.environ.get("CHECKOUT_ASSISTANT_KEY", "")


def _is_cognito_session(claims: Dict[str, Any]) -> bool:
    """Return True if the request was authenticated via a Cognito JWT cookie (not internal key)."""
    mode = str((claims or {}).get("auth_mode") or "").strip().lower()
    return mode not in ("internal-key", "managed-token")


def _is_assistant_request(event: Dict[str, Any]) -> bool:
    """Return True if the request carries the checkout-service-assistant key."""
    if not CHECKOUT_ASSISTANT_KEY:
        return False
    headers = event.get("headers") or {}
    key = (
        headers.get("x-checkout-assistant-key")
        or headers.get("X-Checkout-Assistant-Key")
        or ""
    )
    return key == CHECKOUT_ASSISTANT_KEY


# ENC-TSK-L92 / ENC-ISS-501: escalation approve/deny decider allowlist.
# _is_cognito_session is a fail-open blocklist (excludes only auth_mode in
# {"internal-key", "managed-token"} -- any other or absent auth_mode passes),
# which let a non-human Cognito-authenticated identity self-approve
# governance-bypass escalations. This adds a positive allowlist on top: the
# decider's claims.email must appear in a human-Console-only S3 document that
# no Lambda role (including this one) has write access to -- only s3:GetObject.
ESCALATION_APPROVER_ALLOWLIST_BUCKET = os.environ.get(
    "ESCALATION_APPROVER_ALLOWLIST_BUCKET", "enceladus-356364570033-us-west-2-an"
)
ESCALATION_APPROVER_ALLOWLIST_KEY = os.environ.get(
    "ESCALATION_APPROVER_ALLOWLIST_KEY", "security/escalation-approvers.md"
)
_ESCALATION_ALLOWLIST_CACHE_TTL = 60.0
_escalation_allowlist_cache: Dict[str, Any] = {"emails": None, "fetched_at": 0.0}


def _load_escalation_approver_allowlist() -> Set[str]:
    """Fetch and parse the escalation-approver allowlist S3 document, cached 60s.

    Fails CLOSED: any fetch or parse error returns an empty set (nobody is
    authorized) rather than silently falling back to "allow everyone" the way
    the previous blocklist-only check did.
    """
    now = time.time()
    cached = _escalation_allowlist_cache.get("emails")
    fetched_at = _escalation_allowlist_cache.get("fetched_at") or 0.0
    if cached is not None and (now - fetched_at) < _ESCALATION_ALLOWLIST_CACHE_TTL:
        return cached
    try:
        s3 = boto3.client("s3", region_name=os.environ.get("SECRETS_REGION") or os.environ.get("AWS_REGION"))
        obj = s3.get_object(Bucket=ESCALATION_APPROVER_ALLOWLIST_BUCKET, Key=ESCALATION_APPROVER_ALLOWLIST_KEY)
        body = obj["Body"].read().decode("utf-8")
        emails: Set[str] = set()
        # Parsed without a yaml dependency: the document's fenced yaml block
        # uses `- email: "..."` list entries; pull the value off any such
        # line regardless of the leading "- " list marker.
        for line in body.splitlines():
            stripped = line.strip()
            if stripped.startswith("- "):
                stripped = stripped[2:].strip()
            if stripped.startswith("email:"):
                value = stripped.split(":", 1)[1].strip().strip('"').strip("'")
                if value:
                    emails.add(value.lower())
        _escalation_allowlist_cache["emails"] = emails
        _escalation_allowlist_cache["fetched_at"] = now
        return emails
    except Exception as exc:  # noqa: BLE001 — fail closed on any fetch/parse error
        logger.error(
            "escalation approver allowlist fetch failed (fail-closed, denying all deciders): %s", exc
        )
        return set()


def _is_allowlisted_escalation_decider(claims: Dict[str, Any]) -> bool:
    email = str((claims or {}).get("email") or "").strip().lower()
    if not email:
        return False
    return email in _load_escalation_approver_allowlist()


# ENC-TSK-M12 / ENC-ISS-501: structural human-principal enforcement.
# The email allowlist above authorizes WHICH identities may decide; this
# predicate enforces WHAT KIND of token may decide at all. _verify_token in
# this module deliberately accepts Cognito ACCESS tokens (token_use=access,
# client_id match) for the general API surface, and machine-operated Cognito
# users in the human pool (e.g. terminal-agent@enceladus.internal, mintable
# via coordination auth.cognito_session) carry genuine ID tokens. Neither may
# ever decide an escalation, regardless of allowlist contents: escalations
# exist specifically to route FSM-forbidden mutations through io's explicit
# HUMAN approval. Fail-closed on every absent or unrecognized claim.
def _escalation_human_client_ids() -> Set[str]:
    """App clients whose ID tokens may represent a human escalation decider.

    ESCALATION_HUMAN_CLIENT_IDS (comma-separated) when set; otherwise the
    interactive PWA client (COGNITO_CLIENT_ID). Read per-call so tests and
    live config changes take effect without module reload.
    """
    raw = os.environ.get("ESCALATION_HUMAN_CLIENT_IDS", "") or COGNITO_CLIENT_ID or ""
    return {part.strip() for part in raw.split(",") if part.strip()}


def _escalation_machine_email_domains() -> Set[str]:
    """Email domains that mark a machine-operated Cognito principal."""
    raw = os.environ.get("ESCALATION_MACHINE_EMAIL_DOMAINS", "enceladus.internal")
    return {part.strip().lower() for part in raw.split(",") if part.strip()}


def _is_human_cognito_principal(claims: Dict[str, Any]) -> bool:
    """True only for an interactive human Cognito ID-token principal.

    Rejects (fail-closed, in order):
      - anything but a Cognito ID token (token_use != "id"): access tokens,
        client_credentials/M2M grants, internal-key and managed-token modes
        (which carry no token_use at all);
      - bare machine-client shapes (client_id claim without an aud claim);
      - ID tokens minted for an app client outside the human-client allowlist
        (e.g. the agent M2M client) or when no allowlist is configured;
      - identities whose email is absent or under a machine principal domain
        (e.g. *@enceladus.internal).
    """
    claims = claims or {}
    if claims.get("auth_mode") == "hub_exchange":
        # DVP-TSK-A17: a verified HubExchange principal (human, allow-list checked by the caller).
        return _hub_exchange is not None and _hub_exchange.is_human_hub_principal(claims)
    if str(claims.get("token_use") or "").strip().lower() != "id":
        return False
    if claims.get("client_id") and not claims.get("aud"):
        return False
    aud = claims.get("aud")
    if isinstance(aud, (list, tuple, set)):
        aud_values = {str(a or "").strip() for a in aud}
    else:
        aud_values = {str(aud or "").strip()}
    aud_values.discard("")
    allowed_clients = _escalation_human_client_ids()
    if not allowed_clients or not (aud_values & allowed_clients):
        return False
    email = str(claims.get("email") or "").strip().lower()
    if not email or "@" not in email:
        return False
    domain = email.rsplit("@", 1)[1]
    if domain in _escalation_machine_email_domains():
        return False
    return True


def _require_component_decider(claims: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """ENC-TSK-S82 / ENC-ISS-805: component-registry decider guard.

    Returns None when the caller may decide, else a 403 COMPONENT_DECIDER_REQUIRED
    response. Mirrors the escalation decider guard (ENC-ISS-501): the caller must be
    an interactive human Cognito ID-token principal (_is_human_cognito_principal) AND
    appear on the Console-only approver allowlist. _is_cognito_session is a fail-open
    blocklist, so internal-key, managed-token and machine Cognito principals (for
    example terminal-agent@enceladus.internal) are all refused here. Fail-closed.
    """
    if _is_human_cognito_principal(claims) and _is_allowlisted_escalation_decider(claims):
        return None
    logger.warning(
        "component decider guard refused: principal not a human allowlisted decider "
        "(auth_mode=%r, token_use=%r, email=%r)",
        (claims or {}).get("auth_mode"), (claims or {}).get("token_use"),
        (claims or {}).get("email"),
    )
    return _error(
        403,
        (
            "Component registry mutations require an interactive human Cognito ID "
            "token for an identity on the approver allowlist. Internal-key, "
            "managed-token and machine principals are structurally rejected."
        ),
        code="COMPONENT_DECIDER_REQUIRED",
    )


def _ddb_to_py(item: Dict[str, Any]) -> Dict[str, Any]:
    """Convert a DynamoDB low-level item dict to plain Python."""
    ds = TypeDeserializer()
    return {k: ds.deserialize(v) for k, v in item.items()}


def _py_to_ddb(obj: Any) -> Dict[str, Any]:
    """Convert a plain Python dict to DynamoDB low-level format."""
    ss = TypeSerializer()
    return {k: ss.serialize(v) for k, v in obj.items() if v is not None}


def _component_slug(name: str) -> str:
    """Convert a component name to a slug for component_id generation."""
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return f"comp-{slug}"


def _handle_components_list(event: Dict[str, Any]) -> Dict[str, Any]:
    """GET /api/v1/coordination/components — list components with optional filters."""
    ddb = _get_ddb()
    params = event.get("queryStringParameters") or {}
    project_id_filter = (params.get("project_id") or "").strip()
    category_filter = (params.get("category") or "").strip()
    status_filter = (params.get("status") or "").strip()
    kind_filter = (params.get("kind") or "").strip().lower()
    proposal_status_filter = (params.get("proposal_status") or "").strip().lower()
    if kind_filter == "ownership":  # ENC-TSK-U25-0F
        return _ownership_api.ownership_read(_HOST, params)
    if kind_filter == "scope":  # ENC-TSK-U28-0G
        return _ownership_api.scope_settings_read(_HOST)
    if kind_filter == "proposal":
        # status filters the component 'status' attribute; for proposals it is proposal_status.
        status_filter = ""

    try:
        if project_id_filter:
            # Query project-name-index GSI
            kwargs: Dict[str, Any] = {
                "TableName": COMPONENTS_TABLE,
                "IndexName": "project-name-index",
                "KeyConditionExpression": "project_id = :pid",
                "ExpressionAttributeValues": {":pid": {"S": project_id_filter}},
            }
            if category_filter:
                kwargs["FilterExpression"] = "category = :cat"
                kwargs["ExpressionAttributeValues"][":cat"] = {"S": category_filter}
            if status_filter:
                fe = kwargs.get("FilterExpression", "")
                kwargs["FilterExpression"] = (fe + " AND #st = :st") if fe else "#st = :st"
                kwargs.setdefault("ExpressionAttributeNames", {})["#st"] = "status"
                kwargs["ExpressionAttributeValues"][":st"] = {"S": status_filter}
            resp = ddb.query(**kwargs)
            items = [_ddb_to_py(i) for i in resp.get("Items", [])]
        elif category_filter:
            # Query category-updated-index GSI
            kwargs = {
                "TableName": COMPONENTS_TABLE,
                "IndexName": "category-updated-index",
                "KeyConditionExpression": "category = :cat",
                "ExpressionAttributeValues": {":cat": {"S": category_filter}},
            }
            if status_filter:
                kwargs["FilterExpression"] = "#st = :st"
                kwargs["ExpressionAttributeNames"] = {"#st": "status"}
                kwargs["ExpressionAttributeValues"][":st"] = {"S": status_filter}
            resp = ddb.query(**kwargs)
            items = [_ddb_to_py(i) for i in resp.get("Items", [])]
        else:
            # Full scan (small table, acceptable)
            kwargs = {"TableName": COMPONENTS_TABLE}
            filter_exprs = []
            attr_names: Dict[str, str] = {}
            attr_vals: Dict[str, Any] = {}
            if status_filter:
                filter_exprs.append("#st = :st")
                attr_names["#st"] = "status"
                attr_vals[":st"] = {"S": status_filter}
            if filter_exprs:
                kwargs["FilterExpression"] = " AND ".join(filter_exprs)
                kwargs["ExpressionAttributeNames"] = attr_names
                kwargs["ExpressionAttributeValues"] = attr_vals
            items = []
            while True:
                resp = ddb.scan(**kwargs)
                items.extend([_ddb_to_py(i) for i in resp.get("Items", [])])
                last = resp.get("LastEvaluatedKey")
                if not last:
                    break
                kwargs["ExclusiveStartKey"] = last

        # ENC-TSK-U25-0F: manifest and companion rows are never components or proposals.
        items = [i for i in items if not _ownership_store.is_ownership_row(i)]
        if kind_filter == "proposal":
            want = proposal_status_filter or "pending"
            chosen = [
                i for i in items
                if i.get("record_kind") == "proposal" and (i.get("proposal_status") or "pending") == want
            ]
            proposals = [_proposal_view(i) for i in chosen]
            _ownership_api.refresh_conflicts(_HOST, list(zip(chosen, proposals)))
            return _response(200, {"success": True, "proposals": proposals, "count": len(proposals)})
        items = [
            _component_record_with_v3_compat(item) for item in items
            if item.get("record_kind") != "proposal"
        ]
        return _response(200, {"success": True, "components": items, "count": len(items)})
    except Exception as exc:
        logger.exception("components_list failed")
        return _error(500, f"Failed to list components: {exc}")


def _component_edges_view(component_id: str, project_id: str) -> List[Dict[str, Any]]:
    """Forward DESIGNS/IMPLEMENTS/DEPLOYS edges of a component with lock state (ENC-TSK-S82 AC6).

    Reads the relationship rows `_handle_components_add_edge` writes (tracker table, key
    project_id + record_id prefix `rel#<component>#`): a key query, never a scan. Best-effort:
    a read failure returns [] so the component read itself still succeeds.
    """
    if not project_id:
        return []
    rel_to_edge = {rel: et for et, (rel, _inv) in _COMPONENT_EDGE_REL_NAMES.items()}
    try:
        resp = _get_ddb().query(
            TableName=TRACKER_TABLE,
            KeyConditionExpression="project_id = :p AND begins_with(record_id, :pre)",
            ExpressionAttributeValues={
                ":p": {"S": project_id},
                ":pre": {"S": f"rel#{component_id}#"},
            },
            Limit=100,
        )
    except Exception:
        logger.warning("components_get edge query failed for %s", component_id)
        return []
    edges: List[Dict[str, Any]] = []
    for raw in resp.get("Items", []):
        row = _ddb_to_py(raw)
        if row.get("is_inverse") or row.get("source_id") != component_id:
            continue
        edge_type = row.get("edge_type") or rel_to_edge.get(str(row.get("relationship_type") or ""))
        if edge_type not in _COMPONENT_EDGE_TYPES:
            continue
        task_id = str(row.get("target_id") or "")
        locked, details = _edge_is_locked(edge_type, _get_task_record(task_id))
        edges.append(
            {
                "edge_type": edge_type,
                "task_id": task_id,
                "created_at": row.get("created_at"),
                "locked": locked,
                "lock_trigger": details.get("lock_trigger"),
            }
        )
    return edges


def _handle_components_get(component_id: str) -> Dict[str, Any]:
    """GET /api/v1/coordination/components/{id} — fetch single component."""
    ddb = _get_ddb()
    try:
        resp = ddb.get_item(
            TableName=COMPONENTS_TABLE,
            Key={"component_id": {"S": component_id}},
        )
        item = resp.get("Item")
        if not item:
            return _error(404, f"Component '{component_id}' not found")
        # F42: Opacity model (ENC-FTR-076 §7) — OPAQUE_STATUSES are indistinguishable
        # from non-existent components; existence must not be disclosed.
        py_item = _ddb_to_py(item)
        # ENC-TSK-S82: proposals (archived once decided) return their own view and
        # are exempt from the component opacity rule.
        if py_item.get("record_kind") == "proposal":
            view = _proposal_view(py_item)
            _ownership_api.refresh_conflicts(_HOST, [(py_item, view)])
            return _response(200, {"success": True, "proposal": view})
        ls = py_item.get("lifecycle_status", "")
        if ls in _COMPONENT_LIFECYCLE_OPAQUE_STATUSES:
            return _error(404, f"Component '{component_id}' not found")
        return _response(
            200,
            {
                "success": True,
                "component": _component_record_with_v3_compat(py_item),
                "edges": _component_edges_view(component_id, str(py_item.get("project_id") or "")),
            },
        )
    except Exception as exc:
        logger.exception("components_get failed")
        return _error(500, f"Failed to get component: {exc}")


def _handle_components_create(event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    """POST /api/v1/coordination/components — create a new component.

    ENC-TSK-S82 / ENC-ISS-805: io-only (human allowlisted decider). Agents propose via
    /components/propose; they never create a component directly.
    """
    denied = _require_component_decider(claims)
    if denied:
        return denied
    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _component_validation_error(400, "Invalid JSON body", expected_type="object")

    component_name = (body.get("component_name") or "").strip()
    if not component_name:
        return _component_validation_error(
            400,
            "component_name is required",
            field="component_name",
            expected_type="string",
        )

    project_id = (body.get("project_id") or "").strip()
    if not project_id:
        return _component_validation_error(
            400,
            "project_id is required",
            field="project_id",
            expected_type="string",
        )

    category = (body.get("category") or "").strip().lower()
    if not category:
        return _component_validation_error(
            400,
            "category is required",
            field="category",
            expected_type="enum",
            allowed_values=sorted(_COMPONENT_CATEGORIES),
        )
    if category not in _COMPONENT_CATEGORIES:
        return _component_validation_error(
            400,
            f"Invalid category '{category}'. Allowed: {sorted(_COMPONENT_CATEGORIES)}",
            field="category",
            expected_type="enum",
            allowed_values=sorted(_COMPONENT_CATEGORIES),
        )

    # Build component_id from provided slug or derive from name. The v3 identity
    # fields use this for meta sentinels, so compute it before schema validation.
    component_id = (body.get("component_id") or "").strip()
    if not component_id:
        component_id = _component_slug(component_name)
    if "#" in component_id:  # ENC-TSK-U25-0F: "#" keys are the manifest and companion rows
        return _component_validation_error(400, "component_id may not contain '#'", field="component_id")

    # transition_type: Cognito/assistant can set any v3 value; internal key defaults to code
    requested_type = (body.get("transition_type") or "").strip().lower()
    if requested_type and requested_type not in _COMPONENT_TRANSITION_TYPES:
        return _component_validation_error(
            400,
            f"Invalid transition_type '{requested_type}'. Allowed: {sorted(_COMPONENT_TRANSITION_TYPES)}",
            field="transition_type",
            expected_type="enum",
            allowed_values=sorted(_COMPONENT_TRANSITION_TYPES),
        )

    if requested_type and not (_is_cognito_session(claims) or _is_assistant_request(event)):
        return _component_validation_error(
            403,
            (
                "Setting transition_type at create time requires Cognito authentication "
                "(PWA session) or checkout-service-assistant key. "
                "Internal API key callers receive the default 'code'."
            ),
            field="transition_type",
            expected_type="enum",
            allowed_values=sorted(_COMPONENT_TRANSITION_TYPES),
            example_fix={
                "transition_type": "code",
                "note": "Retry without transition_type, or use a Cognito session / checkout-service-assistant key to set a less strict component type.",
            },
        )
    transition_type = requested_type or "code"

    # ENC-TSK-L77 / DOC-157A790F9E8B: required_transition_type is the v3
    # component policy enum. New writes must use code|external_deploy|documentation.
    # required_transition_type is a first-class invariant field. Absent field
    # returns 400 with a descriptive error envelope. No auto-fill from
    # transition_type — the governance intent must be stated explicitly at
    # create time so the checkout_service fail-loud path (AC-3) never trips
    # on silently-defaulted data. Option B (permissive auto-fill with WARNING)
    # was considered and rejected; the chosen behavior is documented in
    # governance_data_dictionary.json :: checkout_service.required_transition_type_enforcement.
    requested_required_type = (body.get("required_transition_type") or "").strip().lower()
    if not requested_required_type:
        return _component_validation_error(
            400,
            (
                "required_transition_type is required and must be one of "
                f"{sorted(_COMPONENT_TRANSITION_TYPES)} (ENC-TSK-L77 / DOC-157A790F9E8B). "
                "This field governs the minimum task strictness enforced by "
                "checkout_service for tasks modifying this component. See "
                "DOC-157A790F9E8B for the v3 component policy rationale."
            ),
            field="required_transition_type",
            expected_type="enum",
            allowed_values=sorted(_COMPONENT_TRANSITION_TYPES),
            example_fix={
                "required_transition_type": "code",
                "hint": (
                    "Use code for repo-produced components, external_deploy for "
                    "third-party or admin-managed resources, and documentation "
                    "for governed docstore/meta components."
                ),
            },
        )
    if requested_required_type not in _COMPONENT_TRANSITION_TYPES:
        return _component_validation_error(
            400,
            (
                f"Invalid required_transition_type '{requested_required_type}'. "
                f"Allowed: {sorted(_COMPONENT_TRANSITION_TYPES)}"
            ),
            field="required_transition_type",
            expected_type="enum",
            allowed_values=sorted(_COMPONENT_TRANSITION_TYPES),
        )
    required_transition_type = requested_required_type

    status_val = (body.get("status") or "active").strip().lower()
    if status_val not in _COMPONENT_STATUSES:
        return _component_validation_error(
            400,
            f"Invalid status '{status_val}'. Allowed: {sorted(_COMPONENT_STATUSES)}",
            field="status",
            expected_type="enum",
            allowed_values=sorted(_COMPONENT_STATUSES),
        )

    hardening_error, hardening_fields = _validate_component_hardening_fields(
        body,
        component_id,
        require_all=True,
    )
    if hardening_error:
        return hardening_error

    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    item: Dict[str, Any] = {
        "component_id": component_id,
        "component_name": component_name,
        "project_id": project_id,
        "category": category,
        "transition_type": transition_type,
        # F50/AC-6: required_transition_type is persisted alongside transition_type;
        # checkout_service reads THIS field for strictness enforcement.
        "required_transition_type": required_transition_type,
        "status": status_val,
        "created_at": now,
        "updated_at": now,
        **hardening_fields,
    }
    if body.get("description"):
        item["description"] = str(body["description"]).strip()
    if body.get("github_repo"):
        item["github_repo"] = str(body["github_repo"]).strip()
    if body.get("source_paths") and isinstance(body["source_paths"], dict):
        item["source_paths"] = body["source_paths"]

    # ENC-TSK-E68 (ENC-PLN-031 Phase 3): capability-declaration fields consumed
    # by the continuous auditor (ENC-TSK-E69) and pre-merge guard (ENC-TSK-E70).
    for field in _COMPONENT_CAPABILITY_FIELDS:
        if field not in body:
            continue
        val = body[field]
        if not isinstance(val, list) or any(not isinstance(v, str) for v in val):
            return _component_validation_error(
                400,
                f"{field} must be a list of strings",
                field=field,
                component_id=component_id,
                expected_type="array[string]",
            )
        item[field] = val
    if "required_checks" in body:  # ENC-TSK-U76
        try:
            item["required_checks"] = _ownership_api.required_checks(_HOST, body["required_checks"])
        except _ownership_api.Refused as refused:
            return refused.response(_HOST)

    ddb = _get_ddb()
    try:
        item, warnings, written = _ownership_api.create_component(
            _HOST, item, body, _resolve_decider_identity(claims), now
        )
        if not written:
            ddb.put_item(
                TableName=COMPONENTS_TABLE,
                Item=_py_to_ddb(item),
                ConditionExpression="attribute_not_exists(component_id)",
            )
        return _response(201, {"success": True, "component": item, **({"warnings": warnings} if warnings else {})})
    except _ownership_api.Refused as refused:
        return refused.response(_HOST)
    except ddb.exceptions.ConditionalCheckFailedException:
        return _error(409, f"Component '{component_id}' already exists")
    except Exception as exc:
        logger.exception("components_create failed")
        return _error(500, f"Failed to create component: {exc}")


_COMPONENT_PROPOSAL_REF_PREFIX = "cprop-"
_COMPONENT_ID_RE = re.compile(r"^comp-[a-z0-9][a-z0-9-]*$")


def _mint_component_proposal_ref() -> str:
    """Server-minted proposal reference: 'cprop-' plus 10 lowercase hex characters."""
    return _COMPONENT_PROPOSAL_REF_PREFIX + uuid.uuid4().hex[:10]


def _is_component_proposal_ref(ref: str) -> bool:
    return str(ref or "").startswith(_COMPONENT_PROPOSAL_REF_PREFIX)


def _proposal_view(item: Dict[str, Any]) -> Dict[str, Any]:
    """Public view of a proposal record. approved_component_id / rejection_reason appear only once set."""
    view = {
        "proposal_ref": item.get("component_id"),
        "record_kind": "proposal",
        "proposal_status": item.get("proposal_status") or "pending",
        "suggested_component_id": item.get("suggested_component_id"),
        "version": int(item.get("version") or 1),
        "display_name": item.get("component_name"),
        "project_id": item.get("project_id"),
        "description": item.get("description"),
        "source_paths": item.get("source_paths") or [],
        "requested_minimum_transition_type": item.get("requested_minimum_transition_type"),
        "proposing_agent_session_id": item.get("proposing_agent_session_id"),
        "proposed_at": item.get("proposed_at"),
        "lifecycle_status": item.get("lifecycle_status"),
        **_ownership_api.proposal_fields(item),
    }
    for key in (
        "component_address", "component_repo_dir", "component_address_class", "component_class",
        "required_checks",
        *_COMPONENT_CAPABILITY_FIELDS,
    ):
        if key in item:
            view[key] = item[key]
    status = view["proposal_status"]
    if status == "approved" and item.get("approved_component_id"):
        view["approved_component_id"] = item["approved_component_id"]
    if status == "rejected" and item.get("rejection_reason"):
        view["rejection_reason"] = item["rejection_reason"]
    if status in ("approved", "rejected"):
        view["decided_by"] = item.get("decided_by")
        view["decided_at"] = item.get("decided_at")
    return view


def _proposal_expected_version(event: Dict[str, Any], body: Dict[str, Any]) -> Tuple[Optional[int], Optional[Dict[str, Any]]]:
    """Read the optimistic-lock version from If-Match or body expected_version.

    Returns (version, None) or (None, error_response): 428 when absent, 400 when not an integer.
    """
    raw = _gate_header(event, "If-Match") or str(
        body.get("expected_version") if body.get("expected_version") is not None else ""
    ).strip()
    if not raw:
        return None, _error(
            428,
            "If-Match header or expected_version is required to decide a component proposal.",
            reason="precondition_required",
        )
    cleaned = raw
    if cleaned.upper().startswith("W/"):
        cleaned = cleaned[2:]
    cleaned = cleaned.strip().strip('"')
    try:
        return int(cleaned), None
    except (TypeError, ValueError):
        return None, _error(
            400, f"expected version must be an integer (got {raw!r})",
            field="expected_version", expected_type="integer",
        )


def _handle_components_propose(event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    """POST /api/v1/coordination/components/propose — agent-initiated component proposal.

    ENC-FTR-076 / ENC-TSK-E08. Writes a component record with lifecycle_status=proposed
    plus an atomic COMPONENT_PROPOSED_BY typed-relationship edge from the component to
    the proposing agent session. Gated by ENABLE_COMPONENT_PROPOSAL.

    Body:
      component_id: str (must start with 'comp-')
      display_name: str
      project_id: str
      source_paths: list[str]
      description: str
      requested_minimum_transition_type: str (v3 enum: code|external_deploy|documentation)
      component_address: str
      component_repo_dir: str
      component_address_class: str
      component_class: str
      proposing_agent_session_id: str (optional; falls back to auth claims sub / write_source provider)
    """
    if not ENABLE_COMPONENT_PROPOSAL:
        return _error(
            503,
            "component.propose is not enabled (ENABLE_COMPONENT_PROPOSAL=false).",
        )

    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _component_validation_error(400, "Invalid JSON body", expected_type="object")

    if str(body.get("proposal_type") or "").strip().lower() == "manifest":  # ENC-TSK-U25-0F
        return _handle_manifest_propose(body, claims)

    # ENC-TSK-S82 slice 2: the proposer never chooses a component ID. The server
    # mints a proposal ref; any ID the proposer sends is advisory only and is
    # decided (and checked for uniqueness) by the human at approval.
    suggested_component_id = (
        body.get("suggested_component_id") or body.get("component_id") or ""
    ).strip()
    if suggested_component_id and not suggested_component_id.startswith("comp-"):
        return _component_validation_error(
            400,
            f"suggested_component_id must start with 'comp-' prefix (got {suggested_component_id!r})",
            field="suggested_component_id", expected_type="string",
            example_fix={"suggested_component_id": "comp-" + re.sub(r"[^a-z0-9]+", "-", suggested_component_id.lower()).strip("-")},
        )
    proposal_ref = _mint_component_proposal_ref()
    component_id = proposal_ref

    display_name = (body.get("display_name") or "").strip()
    if not display_name:
        return _component_validation_error(
            400, "display_name is required", field="display_name", expected_type="string",
        )

    project_id = (body.get("project_id") or "").strip()
    if not project_id:
        return _component_validation_error(
            400, "project_id is required", field="project_id", expected_type="string",
        )

    source_paths = body.get("source_paths") or []
    if not isinstance(source_paths, list):
        return _component_validation_error(
            400, "source_paths must be a list of repo-relative path strings",
            field="source_paths", expected_type="array",
        )
    source_paths = [str(p).strip() for p in source_paths if str(p).strip()]

    description = (body.get("description") or "").strip()

    requested_type = (body.get("requested_minimum_transition_type") or "").strip().lower()
    if not requested_type:
        return _component_validation_error(
            400,
            "requested_minimum_transition_type is required",
            field="requested_minimum_transition_type", expected_type="enum",
            allowed_values=sorted(_COMPONENT_TRANSITION_TYPES),
        )
    if requested_type not in _COMPONENT_TRANSITION_TYPES:
        return _component_validation_error(
            400,
            f"Invalid requested_minimum_transition_type '{requested_type}'. Allowed: {sorted(_COMPONENT_TRANSITION_TYPES)}",
            field="requested_minimum_transition_type", expected_type="enum",
            allowed_values=sorted(_COMPONENT_TRANSITION_TYPES),
        )

    # Resolve proposing agent session id: explicit body field wins; then claims.sub;
    # then write_source.provider; fall back to 'unknown'. The downstream graph edge
    # target is placeholder-MERGEd by graph_sync (ENC-TSK-E06 tags is_placeholder=true).
    proposing_agent_session_id = (body.get("proposing_agent_session_id") or "").strip()
    if not proposing_agent_session_id and claims:
        proposing_agent_session_id = str(claims.get("sub") or "").strip()
    if not proposing_agent_session_id:
        ws = body.get("write_source") or {}
        proposing_agent_session_id = str(ws.get("provider") or "").strip()
    if not proposing_agent_session_id:
        return _component_validation_error(
            400,
            "proposing_agent_session_id is required (explicit body field, Cognito sub, or write_source.provider)",
            field="proposing_agent_session_id", expected_type="string",
        )

    hardening_error, hardening_fields = _validate_component_hardening_fields(
        {**body, "required_transition_type": requested_type},
        # ENC-TSK-S88: meta sentinels validate against the suggested ID, not the cprop- ref.
        suggested_component_id or component_id,
        require_all=True,
    )
    if hardening_error:
        return hardening_error

    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    component_item: Dict[str, Any] = {
        "component_id": proposal_ref,
        "record_kind": "proposal",
        "proposal_status": "pending",
        "version": 1,
        "component_name": display_name,
        "project_id": project_id,
        "category": (body.get("category") or "proposed").strip().lower() or "proposed",
        "transition_type": requested_type,   # placeholder until approval adjusts it
        # F50/AC-6: stamp required_transition_type at propose time so the
        # proposed record already carries the governed invariant field.
        # Approval may override via _handle_components_approve.
        "required_transition_type": requested_type,
        "status": "active",                    # active per _COMPONENT_STATUSES; governance lives on lifecycle_status
        "lifecycle_status": "proposed",
        "proposing_agent_session_id": proposing_agent_session_id,
        "requested_minimum_transition_type": requested_type,
        "source_paths": source_paths,
        "description": description,
        "created_at": now,
        "updated_at": now,
        "proposed_at": now,
        **hardening_fields,
    }
    if suggested_component_id:
        component_item["suggested_component_id"] = suggested_component_id

    # ENC-TSK-E68 (ENC-PLN-031 Phase 3): capability declarations at proposal
    # time. Optional; the continuous auditor and pre-merge guard use these
    # to diff proposed capabilities against the deploy role / CFN / env
    # secrets before approval.
    for field in _COMPONENT_CAPABILITY_FIELDS:
        if field not in body:
            continue
        val = body[field]
        if not isinstance(val, list) or any(not isinstance(v, str) for v in val):
            return _component_validation_error(
                400,
                f"{field} must be a list of strings",
                field=field,
                component_id=component_id,
                expected_type="array[string]",
            )
        component_item[field] = val

    # ENC-TSK-U25-0F: claims are judged when proposed; an overlap with a standing
    # component is stored and shown, and refuses at approval.
    try:
        if "required_checks" in body:  # ENC-TSK-U76: an agent may name them; io's approval decides
            component_item["required_checks"] = _ownership_api.required_checks(_HOST, body["required_checks"])
        component_item.update(_ownership_api.review_single(_HOST, component_item, body))
    except _ownership_api.Refused as refused:
        return refused.response(_HOST)

    failed = _store_component_proposal(component_item, proposing_agent_session_id, now)
    if failed:
        return failed
    _announce_component_proposal(
        proposal_ref, project_id, proposing_agent_session_id, requested_type, suggested_component_id
    )

    return _response(
        201,
        {
            "success": True,
            "proposal_ref": proposal_ref,
            "proposal_status": "pending",
            "suggested_component_id": suggested_component_id or None,
            "version": 1,
            "lifecycle_status": "proposed",
            "proposing_agent_session_id": proposing_agent_session_id,
            "requested_minimum_transition_type": requested_type,
            "review": component_item["review"],
        },
    )


def _handle_manifest_propose(body: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    """POST /components/propose with proposal_type=manifest (ENC-TSK-U25-0F, ruling D1)."""
    session = str(body.get("proposing_agent_session_id") or (claims or {}).get("sub")
                  or (body.get("write_source") or {}).get("provider") or "").strip()
    if not session:
        return _component_validation_error(
            400,
            "proposing_agent_session_id is required (explicit body field, Cognito sub, or write_source.provider)",
            field="proposing_agent_session_id", expected_type="string",
        )
    proposal_ref = _mint_component_proposal_ref()
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    try:
        item = _ownership_api.build_manifest_proposal(_HOST, body, proposal_ref, session, now)
    except _ownership_api.Refused as refused:
        return refused.response(_HOST)
    except Exception as exc:
        logger.exception("components_propose manifest failed")
        return _error(500, f"Failed to propose the manifest: {exc}")
    failed = _store_component_proposal(item, session, now)
    if failed:
        return failed
    _announce_component_proposal(proposal_ref, item["project_id"], session, "", "")
    return _response(
        201,
        {
            "success": True,
            "proposal_ref": proposal_ref,
            "proposal_status": "pending",
            "proposal_type": "manifest",
            "repo": item["repo"],
            "version": 1,
            "lifecycle_status": "proposed",
            "proposing_agent_session_id": session,
            "review": item["review"],
        },
    )


def _store_component_proposal(
    component_item: Dict[str, Any], proposing_agent_session_id: str, now: str
) -> Optional[Dict[str, Any]]:
    """Write a proposal record and its COMPONENT_PROPOSED_BY edge in one transaction.
    Returns None, or the error response."""
    proposal_ref = component_id = component_item["component_id"]
    project_id = component_item["project_id"]

    # Build an rel# pair for the COMPONENT_PROPOSED_BY typed edge. Schema mirrors
    # tracker_mutation/_handle_create_relationship._rel_item so graph_sync projects
    # it uniformly via RELATIONSHIP_TYPE_TO_EDGE_LABEL without a custom branch.
    rel_type = "component-proposed-by"
    inverse_type = "proposes-component"
    forward_sk = f"rel#{component_id}#{rel_type}#{proposing_agent_session_id}"
    inverse_sk = f"rel#{proposing_agent_session_id}#{inverse_type}#{component_id}"

    def _rel_item(sk: str, rt: str, src: str, tgt: str, is_inv: bool, canon_sk: str) -> Dict[str, Any]:
        return {
            "project_id": {"S": project_id},
            "record_id": {"S": sk},
            "record_type": {"S": "relationship"},
            "relationship_type": {"S": rt},
            "source_id": {"S": src},
            "target_id": {"S": tgt},
            "weight": {"N": "1.0"},
            "confidence": {"N": "1.0"},
            "reason": {"S": f"component.propose auto-edge for {component_id}"},
            "provenance": {"S": "system"},
            "is_inverse": {"BOOL": is_inv},
            "canonical_edge_id": {"S": canon_sk},
            "created_at": {"S": now},
            "updated_at": {"S": now},
            "write_kind": {"S": "governed"},  # ENC-TSK-S47-0B
        }

    forward_rel = _rel_item(forward_sk, rel_type, component_id, proposing_agent_session_id, False, forward_sk)
    inverse_rel = _rel_item(inverse_sk, inverse_type, proposing_agent_session_id, component_id, True, forward_sk)

    ddb = _get_ddb()
    try:
        from enceladus_shared.relationship_store import build_create_transact_puts

        transact_items = [
            {
                "Put": {
                    "TableName": COMPONENTS_TABLE,
                    "Item": _py_to_ddb(component_item),
                    "ConditionExpression": "attribute_not_exists(component_id)",
                }
            },
            *build_create_transact_puts(TRACKER_TABLE, forward_rel, inverse_rel),
        ]
        ddb.transact_write_items(TransactItems=transact_items)
    except ddb.exceptions.TransactionCanceledException as exc:
        reasons = getattr(exc, "response", {}).get("CancellationReasons") or []
        if any((r or {}).get("Code") == "ConditionalCheckFailed" for r in reasons):
            return _error(409, f"Component '{component_id}' already exists or proposal edge already present")
        logger.exception("components_propose transaction failed")
        return _error(500, f"Failed to propose component: {exc}")
    except Exception as exc:
        logger.exception("components_propose failed")
        return _error(500, f"Failed to propose component: {exc}")
    return None


def _announce_component_proposal(
    proposal_ref: str,
    project_id: str,
    proposing_agent_session_id: str,
    requested_type: str,
    suggested_component_id: str,
) -> None:
    _publish_component_proposed_event(
        proposal_ref=proposal_ref,
        project_id=project_id,
        proposing_agent_session_id=proposing_agent_session_id,
        requested_minimum_transition_type=requested_type,
    )
    # ENC-TSK-S82 AC8: one best-effort push per new proposal over the existing notify path.
    try:
        notify_v2.handle_component_proposal_push(
            sys.modules[__name__], proposal_ref, project_id, suggested_component_id or ""
        )
    except Exception:  # noqa: BLE001 -- notification never fails the proposal
        logger.warning("component proposal push failed for %s", proposal_ref)


COMPONENT_EVENTS_TOPIC_ARN = os.environ.get("COMPONENT_EVENTS_TOPIC_ARN", "")
COMPONENT_PROPOSAL_PWA_DEEP_LINK = os.environ.get(
    "COMPONENT_PROPOSAL_PWA_DEEP_LINK",
    "https://enceladus.jreese.net/components?filter=pending",
)


def _publish_component_proposed_event(
    *,
    proposal_ref: str,
    project_id: str,
    proposing_agent_session_id: str,
    requested_minimum_transition_type: str,
) -> None:
    """Publish a ComponentProposed SNS event after a successful component.propose write.

    ENC-FTR-076 / ENC-TSK-E11. Failures are logged but never raised — the
    DynamoDB write is the source of truth and SNS notification is best-effort.
    """
    if not COMPONENT_EVENTS_TOPIC_ARN:
        logger.info("component.propose: COMPONENT_EVENTS_TOPIC_ARN not configured; skipping SNS publish")
        return
    payload = {
        "event_type": "component.proposed",
        "proposal_ref": proposal_ref,
        "project_id": project_id,
        "proposing_agent_session_id": proposing_agent_session_id,
        "requested_minimum_transition_type": requested_minimum_transition_type,
        "pwa_deep_link": COMPONENT_PROPOSAL_PWA_DEEP_LINK,
    }
    try:
        sns = boto3.client(
            "sns",
            region_name=os.environ.get("DYNAMODB_REGION") or os.environ.get("AWS_REGION"),
        )
        sns.publish(
            TopicArn=COMPONENT_EVENTS_TOPIC_ARN,
            Subject=f"Component proposed: {proposal_ref}",
            Message=json.dumps(payload),
        )
    except Exception as exc:
        logger.warning("component.propose SNS publish failed for %s: %s", proposal_ref, exc)


def _publish_component_lifecycle_event(event_type: str, payload: dict) -> None:
    """Publish a component lifecycle SNS event (approve/revert/deprecate/restore).

    ENC-TSK-F45 / ENC-FTR-076 AC[4]. Best-effort — DynamoDB write is source of
    truth; SNS failure is logged but never re-raised.
    """
    if not COMPONENT_EVENTS_TOPIC_ARN:
        logger.info("%s: COMPONENT_EVENTS_TOPIC_ARN not configured; skipping SNS publish", event_type)
        return
    try:
        sns = boto3.client(
            "sns",
            region_name=os.environ.get("DYNAMODB_REGION") or os.environ.get("AWS_REGION"),
        )
        sns.publish(
            TopicArn=COMPONENT_EVENTS_TOPIC_ARN,
            Subject=f"Component {event_type}: {payload.get('component_id', '')}",
            Message=json.dumps(payload),
        )
    except Exception as exc:
        logger.warning("%s SNS publish failed for %s: %s", event_type, payload.get("component_id", ""), exc)


def _resolve_decider_identity(claims: Dict[str, Any]) -> str:
    """Return a stable identifier for the human approver/rejecter from Cognito claims."""
    return (
        str(claims.get("email") or "").strip()
        or str(claims.get("cognito:username") or "").strip()
        or str(claims.get("sub") or "").strip()
        or "unknown"
    )


_PROPOSAL_ONLY_FIELDS = (
    "record_kind", "proposal_status", "suggested_component_id", "version",
    "decided_by", "decided_at", "approved_component_id", "rejection_reason",
    "proposal_type", "repo", "changes", "review", "base_claims", "planned_claims",
)


def _read_component_proposal(ddb: Any, proposal_ref: str) -> Optional[Dict[str, Any]]:
    item = ddb.get_item(
        TableName=COMPONENTS_TABLE,
        Key={"component_id": {"S": proposal_ref}},
        ConsistentRead=True,
    ).get("Item")
    if not item:
        return None
    py = _ddb_to_py(item)
    return py if py.get("record_kind") == "proposal" else None


def _proposal_stale_response(proposal: Dict[str, Any], expected: int) -> Dict[str, Any]:
    return _error(
        412,
        "Proposal changed or is no longer pending; re-read it and retry.",
        reason="proposal_changed",
        expected_version=expected,
        proposal=_proposal_view(proposal),
    )


def _approve_component_proposal(
    proposal_ref: str,
    event: Dict[str, Any],
    body: Dict[str, Any],
    approved_by: str,
    now: str,
    *,
    override_type: str,
    override_required_type: str,
    alarm_arn: Optional[str],
) -> Dict[str, Any]:
    """Approve a cprop- proposal: mint the component and archive the proposal in ONE transaction.

    ENC-TSK-S82 slice 2. The human chooses the component ID (override or the proposer's
    suggestion). Version mismatch or non-pending proposal -> 412; ID taken -> 409.
    """
    expected, err = _proposal_expected_version(event, body)
    if err:
        return err

    ddb = _get_ddb()
    try:
        proposal = _read_component_proposal(ddb, proposal_ref)
    except Exception as exc:
        logger.exception("components_approve proposal read failed")
        return _error(500, f"Failed to read proposal: {exc}")
    if not proposal:
        return _error(404, f"Proposal '{proposal_ref}' not found")
    if proposal.get("proposal_status") != "pending" or int(proposal.get("version") or 1) != expected:
        return _proposal_stale_response(proposal, expected)

    if proposal.get("proposal_type") == "manifest":  # ENC-TSK-U25-0F
        try:
            return _ownership_api.approve_manifest(_HOST, proposal, expected, approved_by, now)
        except _ownership_api.ProposalChanged:
            return _proposal_stale_response(_read_component_proposal(ddb, proposal_ref) or proposal, expected)
        except _ownership_api.Refused as refused:
            return refused.response(_HOST)
        except Exception as exc:
            logger.exception("components_approve manifest failed")
            return _error(500, f"Failed to approve the manifest: {exc}")

    chosen = str(body.get("component_id") or "").strip() or str(proposal.get("suggested_component_id") or "").strip()
    if not chosen:
        return _component_validation_error(
            400,
            "component_id is required at approval: the proposal carries no suggested_component_id.",
            field="component_id", expected_type="string",
            example_fix={"component_id": "comp-<name>"},
        )
    if not _COMPONENT_ID_RE.match(chosen):
        return _component_validation_error(
            400,
            f"component_id {chosen!r} must match ^comp-[a-z0-9][a-z0-9-]*$",
            field="component_id", expected_type="string",
        )

    requested = str(proposal.get("requested_minimum_transition_type") or "code")
    required_type = override_required_type or requested
    component_item = {k: v for k, v in proposal.items() if k not in _PROPOSAL_ONLY_FIELDS}
    if "required_checks" in body or "required_checks" in component_item:  # ENC-TSK-U76: io's list, checked now
        try:
            component_item["required_checks"] = _ownership_api.required_checks(
                _HOST, body.get("required_checks", component_item.get("required_checks")),
            )
        except _ownership_api.Refused as refused:
            return refused.response(_HOST)
    component_item.update(
        {
            "component_id": chosen,
            "lifecycle_status": "approved",
            "transition_type": override_type or required_type,
            "required_transition_type": required_type,
            "approved_by": approved_by,
            "approved_at": now,
            "proposal_ref": proposal_ref,
            "created_at": now,
            "updated_at": now,
        }
    )
    if str(component_item.get("component_address_class") or "").lower() == "meta":
        # ENC-TSK-S88: meta sentinels always track the minted component_id (also on io override).
        component_item["component_address"] = f"meta:{chosen}"
        component_item["component_repo_dir"] = f"meta:{chosen}"
    if alarm_arn is not None:
        component_item["alarm_arn"] = alarm_arn

    proposal_update = {
        "TableName": COMPONENTS_TABLE,
        "Key": {"component_id": {"S": proposal_ref}},
        "UpdateExpression": (
            "SET proposal_status = :approved, approved_component_id = :cid, "
            "lifecycle_status = :archived, #v = #v + :one, "
            "decided_by = :by, decided_at = :now, updated_at = :now"
        ),
        "ConditionExpression": "proposal_status = :pending AND #v = :expected",
        "ExpressionAttributeNames": {"#v": "version"},
        "ExpressionAttributeValues": {
            ":approved": {"S": "approved"},
            ":pending": {"S": "pending"},
            ":archived": {"S": "archived"},
            ":cid": {"S": chosen},
            ":by": {"S": approved_by},
            ":now": {"S": now},
            ":one": {"N": "1"},
            ":expected": {"N": str(expected)},
        },
    }
    try:
        # ENC-TSK-U25-0F: component, manifests and proposal in one transaction.
        component_item, warnings = _ownership_api.approve_single(
            _HOST, component_item, proposal, proposal_update, body, approved_by, now
        )
    except _ownership_api.ProposalChanged:
        return _proposal_stale_response(_read_component_proposal(ddb, proposal_ref) or proposal, expected)
    except _ownership_api.Refused as refused:
        return refused.response(_HOST)
    except Exception as exc:
        logger.exception("components_approve proposal transaction failed")
        return _error(500, f"Failed to approve proposal: {exc}")

    _publish_component_lifecycle_event(
        "component.approved",
        {
            "event_type": "component.approved",
            "component_id": chosen,
            "proposal_ref": proposal_ref,
            "project_id": component_item.get("project_id", ""),
            "approved_by_session_id": approved_by,
            "approved_at": now,
        },
    )
    return _response(
        200,
        {
            "success": True,
            "proposal_ref": proposal_ref,
            "proposal_status": "approved",
            "approved_component_id": chosen,
            "component_id": chosen,
            "lifecycle_status": "approved",
            "approved_by": approved_by,
            "approved_at": now,
            "alarm_arn": alarm_arn,
            "version": expected + 1,
            "component": component_item,
            **({"warnings": warnings} if warnings else {}),
        },
    )


def _reject_component_proposal(
    proposal_ref: str,
    event: Dict[str, Any],
    body: Dict[str, Any],
    rejection_reason: str,
    rejected_by: str,
    now: str,
) -> Dict[str, Any]:
    """Reject a cprop- proposal. No component is ever written."""
    expected, err = _proposal_expected_version(event, body)
    if err:
        return err
    ddb = _get_ddb()
    try:
        proposal = _read_component_proposal(ddb, proposal_ref)
    except Exception as exc:
        logger.exception("components_reject proposal read failed")
        return _error(500, f"Failed to read proposal: {exc}")
    if not proposal:
        return _error(404, f"Proposal '{proposal_ref}' not found")
    if proposal.get("proposal_status") != "pending" or int(proposal.get("version") or 1) != expected:
        return _proposal_stale_response(proposal, expected)
    try:
        resp = ddb.update_item(
            TableName=COMPONENTS_TABLE,
            Key={"component_id": {"S": proposal_ref}},
            UpdateExpression=(
                "SET proposal_status = :rejected, rejection_reason = :reason, "
                "lifecycle_status = :archived, #v = #v + :one, "
                "decided_by = :by, decided_at = :now, updated_at = :now"
            ),
            ConditionExpression="proposal_status = :pending AND #v = :expected",
            ExpressionAttributeNames={"#v": "version"},
            ExpressionAttributeValues={
                ":rejected": {"S": "rejected"},
                ":pending": {"S": "pending"},
                ":archived": {"S": "archived"},
                ":reason": {"S": rejection_reason},
                ":by": {"S": rejected_by},
                ":now": {"S": now},
                ":one": {"N": "1"},
                ":expected": {"N": str(expected)},
            },
            ReturnValues="ALL_NEW",
        )
    except ddb.exceptions.ConditionalCheckFailedException:
        current = _read_component_proposal(ddb, proposal_ref) or proposal
        return _proposal_stale_response(current, expected)
    except Exception as exc:
        logger.exception("components_reject proposal update failed")
        return _error(500, f"Failed to reject proposal: {exc}")
    updated = _ddb_to_py(resp.get("Attributes", {}))
    return _response(
        200,
        {
            "success": True,
            "proposal_ref": proposal_ref,
            "proposal_status": "rejected",
            "lifecycle_status": "archived",
            "rejected_by": rejected_by,
            "rejected_at": now,
            "rejection_reason": rejection_reason,
            "version": expected + 1,
            "proposal": _proposal_view(updated),
        },
    )


def _component_changed(component_id: str) -> Dict[str, Any]:
    """409: the row is still there, but no longer what this write was judged on (ENC-TSK-U25-0F)."""
    return _ownership_api.refuse(
        "OWNERSHIP_CHANGED", f"Component '{component_id}' changed while it was being written; retry."
    ).response(_HOST)


def _handle_components_approve(
    component_id: str, event: Dict[str, Any], claims: Dict[str, Any]
) -> Dict[str, Any]:
    """POST /api/v1/coordination/components/{id}/approve — coord-lead approval.

    ENC-FTR-076 / ENC-TSK-E09. Atomically transitions a component from
    lifecycle_status='proposed' to 'active'. Cognito session required (no internal
    API key may approve agent-proposed components). Optional body field
    `transition_type` may override the proposal's requested minimum.
    """
    if not ENABLE_COMPONENT_PROPOSAL:
        return _error(
            503,
            "component.approve is not enabled (ENABLE_COMPONENT_PROPOSAL=false).",
        )
    denied = _require_component_decider(claims)
    if denied:
        return denied

    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _component_validation_error(
            400, "Invalid JSON body", component_id=component_id, expected_type="object",
        )

    override_type = (body.get("transition_type") or "").strip().lower()
    if override_type and override_type not in _COMPONENT_TRANSITION_TYPES:
        return _component_validation_error(
            400,
            f"Invalid transition_type '{override_type}'. Allowed: {sorted(_COMPONENT_TRANSITION_TYPES)}",
            field="transition_type",
            component_id=component_id,
            expected_type="enum",
            allowed_values=sorted(_COMPONENT_TRANSITION_TYPES),
        )

    # F50/AC-6: coord lead may also override required_transition_type at approve
    # time. The propose handler stamps it at proposal time; this path lets the
    # approver tighten or loosen the governed strictness independently of the
    # legacy transition_type field.
    override_required_type = (body.get("required_transition_type") or "").strip().lower()
    if override_required_type and override_required_type not in _COMPONENT_TRANSITION_TYPES:
        return _component_validation_error(
            400,
            (
                f"Invalid required_transition_type '{override_required_type}'. "
                f"Allowed: {sorted(_COMPONENT_TRANSITION_TYPES)}"
            ),
            field="required_transition_type",
            component_id=component_id,
            expected_type="enum",
            allowed_values=sorted(_COMPONENT_TRANSITION_TYPES),
        )

    # ENC-FTR-076 v2 / ENC-TSK-F40 AC[1f] / AC[1i]: io may register a
    # CloudWatch alarm ARN at approval time. Optional; stored verbatim on
    # the component record. v5 EventBridge hook (no runtime effect until v5).
    alarm_arn_raw = body.get("alarm_arn")
    alarm_arn: Optional[str] = None
    if alarm_arn_raw is not None:
        if not isinstance(alarm_arn_raw, str):
            return _component_validation_error(
                400,
                "alarm_arn must be a string (CloudWatch alarm ARN) or omitted.",
                field="alarm_arn",
                component_id=component_id,
                expected_type="string",
            )
        alarm_arn_stripped = alarm_arn_raw.strip()
        if alarm_arn_stripped and not alarm_arn_stripped.startswith("arn:"):
            return _component_validation_error(
                400,
                (
                    "alarm_arn must be a valid AWS ARN starting with 'arn:'. "
                    "Example: 'arn:aws:cloudwatch:us-west-2:123456789012:alarm:MyAlarm'."
                ),
                field="alarm_arn",
                component_id=component_id,
                expected_type="string",
            )
        alarm_arn = alarm_arn_stripped or None

    approved_by = _resolve_decider_identity(claims)
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    if _is_component_proposal_ref(component_id):
        return _approve_component_proposal(
            component_id, event, body, approved_by, now,
            override_type=override_type,
            override_required_type=override_required_type,
            alarm_arn=alarm_arn,
        )

    # ENC-FTR-076 v2: approve now writes lifecycle_status='approved' (the §3.1
    # state-inventory value), not the legacy 'active'. The opacity model
    # classifies 'approved' as PERMITTED so downstream reads/checkout unchanged.
    # v1 records carrying 'active' are handled by the backfill task (AC[5]).
    update_parts = [
        "#ls = :approved",
        "#ua = :now",
        "approved_at = :now",
        "approved_by = :by",
    ]
    attr_names = {"#ls": "lifecycle_status", "#ua": "updated_at"}
    attr_vals: Dict[str, Any] = {
        ":approved": {"S": "approved"},
        ":proposed": {"S": "proposed"},
        ":now": {"S": now},
        ":by": {"S": approved_by},
    }
    if override_type:
        update_parts.append("transition_type = :tt")
        attr_vals[":tt"] = {"S": override_type}
    if override_required_type:
        update_parts.append("required_transition_type = :rtt")
        attr_vals[":rtt"] = {"S": override_required_type}
    if alarm_arn is not None:
        update_parts.append("alarm_arn = :alarm")
        attr_vals[":alarm"] = {"S": alarm_arn}
    if "required_checks" in body:  # ENC-TSK-U76: io may replace the list at approval
        try:
            checks = _ownership_api.required_checks(_HOST, body["required_checks"])
        except _ownership_api.Refused as refused:
            return refused.response(_HOST)
        update_parts.append("required_checks = :rc")
        attr_vals[":rc"] = TypeSerializer().serialize(checks)

    ddb = _get_ddb()
    try:
        # ENC-TSK-U25-0F: approving a proposed row mints a component, so it is judged
        # as a create; claims travel with their manifests in one transaction.
        overrides = {
            key: value for key, value in (
                ("transition_type", override_type), ("required_transition_type", override_required_type)
            ) if value
        }
        approve_kwargs, warnings, written = _ownership_api.approve_proposed_row(
            _HOST, component_id, body, overrides,
            {
                "TableName": COMPONENTS_TABLE,
                "Key": {"component_id": {"S": component_id}},
                "UpdateExpression": "SET " + ", ".join(update_parts),
                "ConditionExpression": "attribute_exists(component_id) AND #ls = :proposed",
                "ExpressionAttributeNames": attr_names,
                "ExpressionAttributeValues": attr_vals,
                "ReturnValues": "ALL_NEW",
            },
            approved_by, now,
        )
        if written:
            resp = {"Attributes": _py_to_ddb(_get_component_record(component_id) or {})}
        else:
            resp = ddb.update_item(**approve_kwargs)
    except _ownership_api.Refused as refused:
        return refused.response(_HOST)
    except ddb.exceptions.ConditionalCheckFailedException:
        # Distinguish missing component vs wrong lifecycle_status with a follow-up read.
        existing = ddb.get_item(
            TableName=COMPONENTS_TABLE,
            Key={"component_id": {"S": component_id}},
        ).get("Item")
        if not existing:
            return _error(404, f"Component '{component_id}' not found")
        current = _ddb_to_py(existing).get("lifecycle_status") or "active"
        if current == "proposed":
            return _component_changed(component_id)
        return _error(
            409,
            f"Component '{component_id}' cannot be approved from lifecycle_status='{current}' (expected 'proposed')",
            component_id=component_id,
            current_lifecycle_status=current,
        )
    except Exception as exc:
        logger.exception("components_approve failed")
        return _error(500, f"Failed to approve component: {exc}")

    updated = _ddb_to_py(resp.get("Attributes", {}))
    _publish_component_lifecycle_event(
        "component.approved",
        {
            "event_type": "component.approved",
            "component_id": component_id,
            "project_id": updated.get("project_id", ""),
            "approved_by_session_id": approved_by,
            "approved_at": now,
        },
    )
    return _response(
        200,
        {
            "success": True,
            "component_id": component_id,
            "lifecycle_status": "approved",
            "approved_by": approved_by,
            "approved_at": now,
            "alarm_arn": alarm_arn,
            "component": updated,
            **({"warnings": warnings} if warnings else {}),
        },
    )


def _handle_components_reject(
    component_id: str, event: Dict[str, Any], claims: Dict[str, Any]
) -> Dict[str, Any]:
    """POST /api/v1/coordination/components/{id}/reject — coord-lead rejection.

    ENC-FTR-076 / ENC-TSK-E09. Atomically transitions a component from
    lifecycle_status='proposed' to 'rejected'. Cognito session required. Body must
    include `rejection_reason` (min 10 chars) so the agent author has actionable
    feedback in the audit trail.
    """
    if not ENABLE_COMPONENT_PROPOSAL:
        return _error(
            503,
            "component.reject is not enabled (ENABLE_COMPONENT_PROPOSAL=false).",
        )
    denied = _require_component_decider(claims)
    if denied:
        return denied

    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _component_validation_error(
            400, "Invalid JSON body", component_id=component_id, expected_type="object",
        )

    rejection_reason = (body.get("rejection_reason") or "").strip()
    if len(rejection_reason) < 10:
        return _component_validation_error(
            400,
            "rejection_reason is required and must be at least 10 characters",
            field="rejection_reason",
            component_id=component_id,
            expected_type="string",
        )

    rejected_by = _resolve_decider_identity(claims)
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    if _is_component_proposal_ref(component_id):
        return _reject_component_proposal(component_id, event, body, rejection_reason, rejected_by, now)

    ddb = _get_ddb()
    try:
        resp = ddb.update_item(
            TableName=COMPONENTS_TABLE,
            Key={"component_id": {"S": component_id}},
            UpdateExpression=(
                "SET #ls = :rejected, #ua = :now, "
                "rejected_at = :now, rejected_by = :by, rejection_reason = :reason "
                "REMOVE ownership_claims"
            ),
            ConditionExpression="attribute_exists(component_id) AND #ls = :proposed",
            ExpressionAttributeNames={"#ls": "lifecycle_status", "#ua": "updated_at"},
            ExpressionAttributeValues={
                ":rejected": {"S": "rejected"},
                ":proposed": {"S": "proposed"},
                ":now": {"S": now},
                ":by": {"S": rejected_by},
                ":reason": {"S": rejection_reason},
            },
            ReturnValues="ALL_NEW",
        )
    except ddb.exceptions.ConditionalCheckFailedException:
        existing = ddb.get_item(
            TableName=COMPONENTS_TABLE,
            Key={"component_id": {"S": component_id}},
        ).get("Item")
        if not existing:
            return _error(404, f"Component '{component_id}' not found")
        current = _ddb_to_py(existing).get("lifecycle_status") or "active"
        return _error(
            409,
            f"Component '{component_id}' cannot be rejected from lifecycle_status='{current}' (expected 'proposed')",
            component_id=component_id,
            current_lifecycle_status=current,
        )
    except Exception as exc:
        logger.exception("components_reject failed")
        return _error(500, f"Failed to reject component: {exc}")

    updated = _ddb_to_py(resp.get("Attributes", {}))
    return _response(
        200,
        {
            "success": True,
            "component_id": component_id,
            "lifecycle_status": "rejected",
            "rejected_by": rejected_by,
            "rejected_at": now,
            "rejection_reason": rejection_reason,
            "component": updated,
        },
    )


# ---------------------------------------------------------------------------
# ENC-TSK-J46 / ENC-FTR-096 Ph2: lesson-candidate curation (approve/reject)
# ---------------------------------------------------------------------------

_LESSON_REQUIRED_PILLARS = {"efficiency", "human_protection", "intention", "alignment"}
_LESSON_VALID_PROVENANCE = ("agent", "human", "mining", "system")


def _validate_lesson_pillar_scores(raw: Any) -> Tuple[Optional[Dict[str, float]], Optional[str]]:
    """Validate a pillar_scores payload, mirroring tracker_mutation's ENC-FTR-054 check."""
    if not isinstance(raw, dict):
        return None, (
            "pillar_scores is required: an object with efficiency, human_protection, "
            "intention, alignment, each a number in [0.0, 1.0]."
        )
    missing = _LESSON_REQUIRED_PILLARS - set(raw.keys())
    if missing:
        return None, f"pillar_scores missing required keys: {sorted(missing)}."
    parsed: Dict[str, float] = {}
    for pillar in _LESSON_REQUIRED_PILLARS:
        try:
            val = float(raw[pillar])
        except (TypeError, ValueError):
            return None, f"pillar_scores.{pillar} must be a number in [0.0, 1.0]. Got: {raw[pillar]!r}"
        if not (0.0 <= val <= 1.0):
            return None, f"pillar_scores.{pillar} must be in [0.0, 1.0]. Got: {val}"
        parsed[pillar] = val
    return parsed, None


def _create_lesson_record(
    project_id: str,
    prefix: str,
    title: str,
    observation: str,
    insight: str,
    evidence_chain: List[str],
    pillar_scores: Dict[str, float],
    *,
    provenance: str = "human",
    category: Optional[str] = None,
    confidence: Optional[float] = None,
    description: Optional[str] = None,
) -> str:
    """Create a governed ENC-LSN record directly against TRACKER_TABLE.

    Mirrors tracker_mutation's ENC-FTR-052 tracker.create_lesson validation
    (observation/insight/evidence_chain/provenance/pillar_scores) so a lesson
    created here is indistinguishable from one created through that surface.
    evidence_chain entries become LEARNED_FROM edges at graph_sync time
    (backend/lambda/graph_sync/lambda_function.py), so passing the source
    lesson-candidate document_id there is what stamps its provenance.
    """
    ddb = _get_ddb()
    now = _now_z()
    for _ in range(5):
        seq = _next_tracker_sequence(project_id, "lesson")
        record_id = _build_record_id(prefix, "lesson", seq)
        item: Dict[str, Any] = {
            "project_id": project_id,
            "record_id": f"lesson#{record_id}",
            "record_type": "lesson",
            "item_id": record_id,
            "title": title,
            "description": description or "",
            "observation": observation,
            "insight": insight,
            "evidence_chain": evidence_chain,
            "provenance": provenance,
            # DynamoDB's TypeSerializer rejects native float (Number values must be
            # Decimal) -- str() round-trip avoids the binary-float precision drift
            # Decimal(float) would introduce.
            "pillar_scores": {k: Decimal(str(v)) for k, v in pillar_scores.items()},
            "status": _DEFAULT_STATUS["lesson"],
            "created_at": now,
            "updated_at": now,
            "sync_version": 1,
            "last_update_note": "Created via coordination API: lesson-candidate approval (ENC-TSK-J46)",
            "history": [
                {
                    "timestamp": now,
                    "status": "created",
                    "description": f"Created via coordination API: {title}",
                }
            ],
        }
        if category:
            item["category"] = category
        if confidence is not None:
            item["confidence"] = Decimal(str(confidence))

        try:
            ddb.put_item(
                TableName=TRACKER_TABLE,
                Item={k: _serialize(v) for k, v in {**item, "write_kind": "governed"}.items()},  # ENC-TSK-S47-0B
                ConditionExpression="attribute_not_exists(record_id)",
            )
            return record_id
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                continue
            raise

    raise RuntimeError("Failed allocating lesson record id after retries")


def _finalize_lesson_candidate_decision(
    document_id: str, new_handoff_status: str, decider: str, note: str
) -> None:
    """Atomically transition a lesson-candidate's handoff_status and append a
    structured decision_log entry, directly against DOCUMENTS_TABLE.

    Written directly (DocumentsTableCandidateDecisionWrite in 02-compute.yaml)
    rather than proxied through document_api's PATCH: that endpoint's
    internal-key auth is shared with the MCP server's agent-facing
    documents.patch relay, so it cannot distinguish an already-Cognito-verified
    coordination_api call from a bare agent session -- routing through it would
    silently reopen the exact autonomous-promotion hole AC4 forbids. Writing
    here keeps the Cognito gate solely at this Lambda's own HTTP layer (checked
    by the caller before this function runs), where it is actually enforceable.
    Raises botocore.exceptions.ClientError (ConditionalCheckFailedException) if
    the candidate is no longer pending (race with a concurrent decision).
    """
    ddb = _get_ddb()
    now = _now_z()
    entry = [{"status": new_handoff_status, "note": note, "by": decider, "at": now}]
    ddb.update_item(
        TableName=DOCUMENTS_TABLE,
        Key={"document_id": _serialize(document_id)},
        UpdateExpression=(
            "SET write_kind = :wk, handoff_status = :new, updated_at = :now, "
            "decision_log = list_append(if_not_exists(decision_log, :empty), :entry)"
        ),
        ConditionExpression=(
            "attribute_exists(document_id) AND document_subtype = :subtype AND handoff_status = :pending"
        ),
        ExpressionAttributeValues={
            ":wk": {"S": "governed"},
            ":new": _serialize(new_handoff_status),
            ":now": _serialize(now),
            ":empty": _serialize([]),
            ":entry": _serialize(entry),
            ":subtype": _serialize("lesson-candidate"),
            ":pending": _serialize("pending"),
        },
    )


# ---------------------------------------------------------------------------
# ENC-FTR-121 Ph3 / ENC-TSK-J70 — Escalations approval surface (DOC-5B888FCA43B8
# §5.7 + §6). Approval is non-delegable by construction: every route here
# verifies a genuine Cognito human session server-side; internal-key, SCI, and
# managed-token credentials are structurally rejected (403). No MCP action maps
# to approve/deny. Approve is the ONLY reachable entry to applyEscalatedMutation
# (tracker_mutation) because status=approved is written nowhere else.
# ---------------------------------------------------------------------------

_ESCALATION_TARGET_SEGMENTS = {"TSK": "task", "ISS": "issue", "FTR": "feature"}


def _invoke_tracker_mutation_api(
    method: str, path: str, body: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """Invoke the tracker_mutation Lambda via the same internal Lambda-invoke
    mechanism as _invoke_document_api. Used by the escalation approval flow to
    drive applyEscalatedMutation (ENC-TSK-J69) after io approval.
    """
    fn_name = TRACKER_MUTATION_LAMBDA_NAME
    if not fn_name:
        raise RuntimeError("TRACKER_MUTATION_LAMBDA_NAME not configured")

    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    internal_key = (COORDINATION_INTERNAL_API_KEY or "").strip()
    if internal_key:
        headers["X-Coordination-Internal-Key"] = internal_key

    invoke_event = {
        "version": "2.0",
        "routeKey": f"{method.upper()} {path}",
        "rawPath": path,
        "requestContext": {"http": {"method": method.upper(), "path": path}},
        "httpMethod": method.upper(),
        "headers": headers,
        "isBase64Encoded": False,
        "body": json.dumps(body) if body is not None else None,
    }

    resp = _get_lambda_client().invoke(
        FunctionName=fn_name,
        InvocationType="RequestResponse",
        Payload=json.dumps(invoke_event).encode("utf-8"),
    )
    raw = resp.get("Payload")
    payload_text = raw.read().decode("utf-8") if raw is not None else ""
    envelope = json.loads(payload_text) if payload_text else {}
    if resp.get("FunctionError"):
        raise RuntimeError(f"tracker mutation invoke error: {envelope}")

    status_code = int(envelope.get("statusCode") or 0)
    inner_raw = envelope.get("body")
    inner: Dict[str, Any] = {}
    if isinstance(inner_raw, str) and inner_raw:
        try:
            inner = json.loads(inner_raw)
        except json.JSONDecodeError:
            inner = {}
    elif isinstance(inner_raw, dict):
        inner = inner_raw
    inner["_status_code"] = status_code
    return inner


# ---------------------------------------------------------------------------
# ENC-TSK-967 (DVP-PLN-013 E4-W1.2): gate-card view + F-10 fail-closed expiry.
# Deliberate mirror of the helpers in tracker_mutation (separate Lambda
# package, no shared import path). Legacy ESC records read back as
# kind=escalation with the F-10 defaults backfilled ON READ (no migration).
# ---------------------------------------------------------------------------
_GATE_KINDS = (
    "acceptance", "reconciliation", "escalation", "tool_call", "limit",
    "security", "stale_lock", "drift", "notice",
)
_GATE_STATES = ("pending", "snoozed", "decided", "expired", "superseded")
# kind -> (default ttl seconds | None, default onExpire, default risk)
_GATE_KIND_DEFAULTS = {
    "acceptance": (7 * 86400, "regenerate", "medium"),
    "reconciliation": (7 * 86400, "regenerate", "medium"),
    "stale_lock": (7 * 86400, "regenerate", "low"),
    "escalation": (72 * 3600, "deny", "high"),
    "tool_call": (72 * 3600, "deny", "high"),
    "security": (72 * 3600, "deny", "critical"),
    "limit": (24 * 3600, "deny", "medium"),
    "drift": (None, "auto_clear", "low"),
    "notice": (7 * 86400, "auto_clear", "low"),
}


def _gate_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _gate_parse_ts(value: Any) -> Optional[dt.datetime]:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def _gate_fmt(ts: dt.datetime) -> str:
    return ts.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _gate_csv(value: Any) -> List[str]:
    return [part.strip() for part in str(value or "").split(",") if part.strip()]


def _escalation_expiry_info(escalation: Dict[str, Any],
                            now: Optional[dt.datetime] = None) -> Dict[str, Any]:
    """{expiresAt, expired, onExpire} -- FAIL-CLOSED: a decision-family record
    whose expiry cannot be established is treated as expired."""
    now = now or _gate_now()
    kind = str(escalation.get("kind") or "escalation")
    ttl, default_on_expire, _risk = _GATE_KIND_DEFAULTS.get(kind, _GATE_KIND_DEFAULTS["escalation"])
    on_expire = str(escalation.get("onExpire") or default_on_expire)
    expires = _gate_parse_ts(escalation.get("expiresAt"))
    if expires is None:
        base = _gate_parse_ts(escalation.get("created_at"))
        if base is not None and ttl is not None:
            expires = base + dt.timedelta(seconds=ttl)
    if expires is None:
        return {"expiresAt": None, "expired": ttl is not None, "onExpire": on_expire}
    return {"expiresAt": _gate_fmt(expires), "expired": now >= expires, "onExpire": on_expire}


def _escalation_gate_view(escalation: Dict[str, Any]) -> None:
    """Additively project kind/family/risk/onExpire/expiresAt/state (D9)."""
    now = _gate_now()
    kind = str(escalation.get("kind") or "escalation")
    _ttl, default_on_expire, default_risk = _GATE_KIND_DEFAULTS.get(kind, _GATE_KIND_DEFAULTS["escalation"])
    escalation["kind"] = kind
    escalation.setdefault("family", "telemetry" if kind in ("drift", "notice") else "decision")
    escalation.setdefault("risk", default_risk)
    escalation.setdefault("onExpire", default_on_expire)
    info = _escalation_expiry_info(escalation, now)
    if not escalation.get("expiresAt") and info["expiresAt"]:
        escalation["expiresAt"] = info["expiresAt"]
    # DVP-TSK-B30: proposedCalls too. tracker_mutation stores producer and recipe gate calls as a
    # JSON string; served raw, the cockpit's `calls.map` threw on DVP-ESC-011..015 and the kit
    # hashed the legacy triple instead of the call. Neither the etag nor the decide basis
    # (_escalation_call_basis) reads this view field, so the parse is view-only.
    for key in ("candidates", "evidence", "blastRadius", "proposedCalls"):
        raw = escalation.get(key)
        if isinstance(raw, str):
            try:
                escalation[key] = json.loads(raw)
            except (ValueError, TypeError):
                pass
    status = escalation.get("status")
    if status == "expired" or (status == "requested" and info["expired"]):
        state = "superseded" if info["onExpire"] == "regenerate" else "expired"
    elif status == "requested":
        snoozed = _gate_parse_ts(escalation.get("snoozedUntil"))
        state = "snoozed" if (snoozed is not None and snoozed > now) else "pending"
    else:
        state = "decided"
    escalation["state"] = state
    # ENC-TSK-967 phase 2a: decide preconditions + the hash-chained log (additive).
    log = _escalation_decision_log(escalation)
    escalation.setdefault("etag", _escalation_etag(escalation))
    # DVP-TSK-B03: the ui-v2 cockpit (decidable, decideCard) and @io-kit/gates consumers key a
    # card by `id`; hub records carry only item_id. Set after the etag (which hashes item_id),
    # so etag and callHash are unchanged. View-only.
    if escalation.get("item_id") and not escalation.get("id"):
        escalation["id"] = str(escalation["item_id"])
    escalation["decision_log"] = log
    escalation["decision_log_head"] = log[-1].get("hash") if log else None
    escalation["decision_log_valid"] = _verify_decision_chain(log)[0]
    # DVP-TSK-A38: every card carries subject {record_id, project, version} (gates.schema).
    # Records written before the gate shape (ENC-FTR-121 escalation.request) have no
    # subject; without one the kit rejects the card and the whole queue fails to load.
    # View-only: etag and callHash do not read subject, so decide is unaffected.
    subject = escalation.get("subject")
    if isinstance(subject, str):
        # Gate records (e.g. recipe.publish, DVP-ESC-011..015) store subject as a JSON string;
        # read it, or the card falls back to its own escalation id as the target record.
        try:
            subject = json.loads(subject)
        except (ValueError, TypeError):
            subject = None
    base = subject if isinstance(subject, dict) else {}
    if isinstance(subject, dict):
        escalation["subject"] = {**base, "project": str(base.get("project") or escalation.get("project_id") or "")}
    # ENC-TSK-R50 / ENC-ISS-864: the backfilled version is never expected_version. That is the
    # requester's filing-time pin (agents passed version_seq), and the kit echoes subject.version
    # as the decide If-Match token, so copying it here made every approve a permanent 412.
    # Pending tracker-targeted cards get the live sync_version from _escalation_bind_live_subject.
    if not str(base.get("record_id") or "").strip() or not isinstance(base.get("version"), str):
        escalation["subject"] = {
            **base,
            "record_id": str(base.get("record_id") or escalation.get("target_record_id")
                             or escalation.get("item_id") or "unknown"),
            "project": str(base.get("project") or escalation.get("project_id") or ""),
            "version": str(base.get("version") or ""),
        }
    requested_by = escalation.get("requested_by")
    if not escalation.get("requestedBy") and isinstance(requested_by, dict):
        session = str(requested_by.get("session_id") or "")
        if session:
            escalation["requestedBy"] = session   # tracker_mutation's read view does the same
    # DVP-TSK-A38 (2): the rest of the client card invariants for legacy records:
    # createdAt in the kit's second-precision UTC form (expiry bounds are checked
    # against it), non-empty {label, ref} evidence, and an assurance-level requiredAuth.
    created = _gate_parse_ts(escalation.get("createdAt") or escalation.get("created_at"))
    if created is not None:
        escalation["createdAt"] = _gate_fmt(created)
    evidence = escalation.get("evidence")
    items = [e for e in evidence if isinstance(e, dict)] if isinstance(evidence, list) else []
    items = [{**e, "label": str(e.get("label") or "evidence"), "ref": str(e.get("ref") or "")} for e in items]
    if not items:
        ref = str(escalation.get("target_record_id") or escalation.get("item_id") or "")
        items = [{"label": "requested change", "ref": ref}]
    escalation["evidence"] = items
    # ES-R7: no step-up tier; any risk is decided with the approver's session.
    if escalation.get("requiredAuth") not in (None, "session", "interactive_human"):
        escalation["requiredAuth"] = "interactive_human"


def _gate_list_project_ids() -> List[str]:
    ddb = _get_ddb()
    ids: List[str] = []
    kwargs: Dict[str, Any] = {"TableName": PROJECTS_TABLE, "ProjectionExpression": "project_id"}
    while True:
        page = ddb.scan(**kwargs)
        for raw in page.get("Items", []):
            pid = (raw.get("project_id") or {}).get("S")
            if pid:
                ids.append(pid)
        last = page.get("LastEvaluatedKey")
        if not last:
            break
        kwargs["ExclusiveStartKey"] = last
    return sorted(set(ids))


def _escalation_payload_dict(escalation: Dict[str, Any]) -> Dict[str, Any]:
    """The escalation payload is stored as a JSON string on the item."""
    raw = escalation.get("payload")
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw:
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else {}
        except (ValueError, TypeError):
            return {}
    return {}


def _read_escalation_item(project_id: str, escalation_id: str) -> Optional[Dict[str, Any]]:
    resp = _get_ddb().get_item(
        TableName=TRACKER_TABLE,
        Key={
            "project_id": _serialize(project_id),
            "record_id": _serialize(f"escalation#{escalation_id}"),
        },
        ConsistentRead=True,
    )
    raw = resp.get("Item")
    return _deserialize(raw) if raw else None


def _read_escalation_target(project_id: str, target_record_id: str) -> Optional[Dict[str, Any]]:
    parts = str(target_record_id or "").split("-")
    record_type = _ESCALATION_TARGET_SEGMENTS.get(parts[1].upper()) if len(parts) >= 3 else None
    if not record_type:
        return None
    resp = _get_ddb().get_item(
        TableName=TRACKER_TABLE,
        Key={
            "project_id": _serialize(project_id),
            "record_id": _serialize(f"{record_type}#{target_record_id}"),
        },
        ConsistentRead=True,
    )
    raw = resp.get("Item")
    return _deserialize(raw) if raw else None


def _escalation_target_version(target: Optional[Dict[str, Any]]) -> str:
    """The target's live If-Match layer-two token: sync_version (legacy 'version'), else ""."""
    if target is None:
        return ""
    raw = target.get("sync_version", target.get("version"))
    return "" if raw is None else str(raw)


def _escalation_bind_live_subject(escalation: Dict[str, Any], target: Optional[Dict[str, Any]]) -> None:
    """ENC-TSK-R50 AC1 / ENC-ISS-864: bind subject.version to the target's live sync_version.

    The kit echoes subject.version as subjectVersion and decide compares it with the live
    sync_version (If-Match layer two), so the token must be read at render time. Only
    tracker-targeted escalations are bound; producer gates (no target_record_id, e.g.
    recipe.publish with a semver subject) keep their stored subject. View-only.
    """
    if not str(escalation.get("target_record_id") or "").strip():
        return
    subject = escalation.get("subject") if isinstance(escalation.get("subject"), dict) else {}
    escalation["subject"] = {
        **subject,
        "record_id": str(subject.get("record_id") or escalation.get("target_record_id")),
        "project": str(subject.get("project") or escalation.get("project_id") or ""),
        "version": _escalation_target_version(target),
    }


def _render_escalation_diff(
    escalation: Dict[str, Any], target: Optional[Dict[str, Any]]
) -> Dict[str, Any]:
    """§5.7 render_diff: fresh current-versus-requested delta computed at render
    time from the LIVE target record — never from the cached request.

    ENC-TSK-R50 AC4: the diff follows the kit GateDiff shape (before, after, renderedAt,
    drift). `drift` is the kit's render-to-click flag, so it is always false at render;
    filing-time drift (expected_version versus the live record) is informational and
    lives in `filed_against`. It never blocks approval.
    """
    payload = _escalation_payload_dict(escalation)
    mutation_type = str(escalation.get("mutation_type") or "")
    diff: Dict[str, Any] = {
        "mutation_type": mutation_type,
        "target_record_id": escalation.get("target_record_id"),
        "renderedAt": _gate_fmt(_gate_now()),
        "before": None,
        "after": None,
        "drift": False,
    }
    if target is None:
        diff["target_missing"] = True
        return diff

    if mutation_type == "deploy_arc_change":
        diff["field"] = "transition_type"
        diff["current"] = target.get("transition_type")
        diff["requested"] = payload.get("new_deploy_arc_type")
    elif mutation_type == "direct_state_override":
        diff["field"] = "status"
        diff["current"] = target.get("status")
        diff["requested"] = payload.get("target_status")
        field_values = payload.get("field_values")
        if isinstance(field_values, dict) and field_values:
            diff["field_values"] = {
                field: {"current": target.get(field), "requested": requested}
                for field, requested in field_values.items()
            }
    elif mutation_type == "delivery_lease":
        # ENC-TSK-T66-0A: io sees who holds the repo now, who would, and the exact end time he would be
        # approving. The deadline counts from his APPROVAL (not from the apply), so the end shown is the
        # one that holds if he approves at the rendered time; the card says so in its own line.
        repo = str(payload.get("repo") or "")
        ttl_raw = payload.get("ttl_days")
        ttl = ttl_raw if isinstance(ttl_raw, int) and not isinstance(ttl_raw, bool) else _delivery_lease.DEFAULT_TTL_DAYS
        rendered = _gate_now()
        # The end io is approving is the EARLIER of the ttl and the session's own claim limit: a lease ends with its
        # session, and a claim (SCI) lasts SCI_TTL_SECONDS from claimed_at. If claimed_at cannot be read the ttl end is
        # kept and the card says so, never a guess.
        ttl_end = rendered + dt.timedelta(days=ttl)
        ends_at = ttl_end
        end_basis = "the lease's own time limit"
        claim_note = ""
        sid = str(payload.get("session_id") or "")
        claimed_at = None
        try:
            node = _agent_id_alloc.get_session(sid) if sid else None
            raw_claimed = str((node or {}).get("claimed_at") or "").strip()
            if raw_claimed:
                claimed_at = dt.datetime.fromisoformat(raw_claimed.replace("Z", "+00:00"))
                if claimed_at.tzinfo is None:
                    claimed_at = claimed_at.replace(tzinfo=dt.timezone.utc)
        except Exception:  # noqa: BLE001 - the card must render even if the session read fails
            claimed_at = None
        if claimed_at is not None:
            claim_end = claimed_at + dt.timedelta(seconds=_agent_id_alloc.SCI_TTL_SECONDS)
            if claim_end < ttl_end:
                ends_at = claim_end
                end_basis = "the session's claim limit"
        else:
            claim_note = "The session's claim time could not be read, so this is the lease's own time limit; the session's claim may end it sooner."
        idle_hours = _agent_id_alloc.AGENT_SESSIONS_IDLE_THRESHOLD_SECONDS / 3600
        idle_hours_text = str(int(idle_hours)) if float(idle_hours).is_integer() else f"{idle_hours:g}"
        diff["field"] = "delivery_lease"
        diff["current"] = None
        diff["requested"] = {
            "repo": repo,
            "session_id": payload.get("session_id"),
            "ttl_days": ttl,
            "ends_at_if_approved_now": _gate_fmt(ends_at),
            "ends_at_basis": end_basis,
            "counts_from": "your approval, not from when it is applied",
            "also_ends": f"It also ends if the session is idle for {idle_hours_text} hours or ends.",
        }
        if claim_note:
            diff["requested"]["ends_at_note"] = claim_note
        # io's word for merges, in plain words beside the repo and end time. The branch is the repo's
        # registry entry (default_ref), never a literal; production is never part of it. A repo whose entry has no
        # default_ref has no separate working branch (its default branch is production), so the card never offers
        # merging there, whatever the payload says.
        mwg = payload.get("merge_when_green") is True
        branch = ""
        try:
            registry = _code_repos.load_registry(_get_ddb(), PROJECTS_TABLE)
            found = _code_repos.lookup(registry, repo)
            branch = str(((found or {}).get("entry") or {}).get("default_ref") or "")
        except Exception:  # noqa: BLE001 - the card must render even if the registry read fails
            branch = ""
        mwg = mwg and bool(branch)
        diff["requested"]["merge_when_green"] = mwg
        diff["requested"]["merge_permission"] = (
            f"May merge pull requests into {branch} when all checks pass, without asking you each time. "
            "Production is never included."
            if mwg else
            "May not merge without asking you. Production is never included."
        )
        try:
            project = str(escalation.get("project_id") or "")
            held = _delivery_lease.read(_get_ddb(), TRACKER_TABLE, project, repo) if project and repo else None
        except Exception:  # noqa: BLE001 - the card must render even if the read fails
            held = None
        if held and not held.get("revoked_at"):
            diff["current"] = {"session_id": held.get("session_id"), "deadline": held.get("deadline")}
    elif mutation_type == _repo_add.MUTATION_TYPE:  # ENC-TSK-U34
        diff["field"] = "repo_add"
        diff["current"] = None
        diff["requested"] = _repo_add.card_text(payload, str(escalation.get("project_id") or ""))
    if diff.get("field"):
        diff["before"] = {diff["field"]: diff.get("current")}
        diff["after"] = {diff["field"]: diff.get("requested")}
        for field, delta in (diff.get("field_values") or {}).items():
            diff["before"][field] = delta["current"]
            diff["after"][field] = delta["requested"]

    diff["target_snapshot"] = {
        "title": target.get("title"),
        "status": target.get("status"),
        "transition_type": target.get("transition_type"),
        "checkout_state": target.get("checkout_state"),
        "sync_version": target.get("sync_version"),
        "updated_at": target.get("updated_at"),
    }
    expected_version = str(escalation.get("expected_version") or "").strip()
    if expected_version:
        # version_seq is a marker too: requests filed before ENC-TSK-R50 pinned it, and it
        # still names the record's last write until the record is written again.
        current_markers = {
            str(target.get("sync_version") or ""),
            str(target.get("updated_at") or ""),
            f"sync_version:{target.get('sync_version')}",
            str(target.get("version_seq") or ""),
        } - {""}
        diff["filed_against"] = {
            "expected_version": expected_version,
            "current_sync_version": str(target.get("sync_version") or ""),
            "current_updated_at": str(target.get("updated_at") or ""),
            "changed": expected_version not in current_markers,
        }
    return diff


def _handle_queue_paused_approvals(event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    """GET /api/v1/coordination/queue/paused-approvals -- ENC-TSK-M27 AC1.

    Surfaces GitHub Actions workflow runs currently blocked on a required
    reviewer for the prod Environment (the promote-gamma-to-prod lane's
    manual approval gate). Cognito-only, same as the escalations feed --
    this is the human "Requires io" queue view, not an agent surface.
    Read-only: two GitHub GET calls per request (list + pending_deployments
    per candidate run), no mutation path.
    """
    if not _is_cognito_session(claims):
        return _error(403, "The io-queue requires a Cognito session (PWA, human-only).")

    if not (GITHUB_APP_ID and GITHUB_INSTALLATION_ID):
        return _response(200, {
            "success": True, "runs": [], "count": 0,
            "note": "GitHub App credentials not configured in this environment",
        })

    status, runs_payload = _github_queue_api_get(
        f"/repos/{GITHUB_QUEUE_REPO}/actions/runs?status=waiting&per_page=20"
    )
    if status != 200:
        logger.error(
            "queue/paused-approvals: GitHub runs list failed status=%s body=%s",
            status, runs_payload,
        )
        return _error(502, "Failed to read paused GitHub Actions runs.")

    paused: List[Dict[str, Any]] = []
    for run in (runs_payload or {}).get("workflow_runs", [])[:20]:
        run_id = run.get("id")
        environments: List[str] = []
        dep_status, deployments = _github_queue_api_get(
            f"/repos/{GITHUB_QUEUE_REPO}/actions/runs/{run_id}/pending_deployments"
        )
        if dep_status == 200 and isinstance(deployments, list):
            environments = [
                str((dep.get("environment") or {}).get("name") or "")
                for dep in deployments
            ]
        # Only surface runs actually paused on the prod Environment gate;
        # if pending_deployments couldn't be read, fall back to including the
        # run rather than silently dropping a real approval need.
        # ENC-TSK-T84: the environment was renamed v3-prod -> prod; runs paused before the rename still report the old
        # name, so both are accepted (deprecated: drop the old one once no such run can exist).
        if environments and not any(env.lower() in ("prod", "v3-prod") for env in environments):
            continue
        paused.append({
            "id": run_id,
            "run_url": run.get("html_url"),
            "requesting_workflow": run.get("name") or run.get("path"),
            "environments": environments,
            "head_sha": run.get("head_sha"),
            "created_at": run.get("created_at"),
        })

    return _response(200, {"success": True, "runs": paused, "count": len(paused)})


def _handle_queue_stale_locks(event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    """GET /api/v1/coordination/queue/stale-locks -- ENC-TSK-M27 AC1.

    Read-only Scan of the projects table for checked-out task records past
    STALE_CHECKOUT_THRESHOLD_MINUTES, mirroring the detection core in
    backend/lambda/stale_checkout_monitor/lambda_function.py (DOC-476D273C6566)
    so the PWA queue agrees with the scheduled monitor's CloudWatch signal.
    """
    if not _is_cognito_session(claims):
        return _error(403, "The io-queue requires a Cognito session (PWA, human-only).")

    ddb = _get_ddb()
    kwargs: Dict[str, Any] = {
        "TableName": PROJECTS_TABLE,
        "FilterExpression": "#rt = :task AND #cs = :checked_out",
        "ExpressionAttributeNames": {"#rt": "record_type", "#cs": "checkout_state"},
        "ExpressionAttributeValues": {
            ":task": _serialize("task"),
            ":checked_out": _serialize("checked_out"),
        },
    }
    items: List[Dict[str, Any]] = []
    try:
        while True:
            page = ddb.scan(**kwargs)
            items.extend(_deserialize(raw) for raw in page.get("Items", []))
            last_key = page.get("LastEvaluatedKey")
            if not last_key or len(items) >= 500:
                break
            kwargs["ExclusiveStartKey"] = last_key
    except Exception as exc:
        logger.error("queue/stale-locks scan failed: %s", exc)
        return _error(500, "Failed to read stale-checkout locks.")

    now = dt.datetime.now(dt.timezone.utc)
    threshold = STALE_CHECKOUT_THRESHOLD_MINUTES
    stale: List[Dict[str, Any]] = []
    for item in items:
        raw_ts = item.get("checked_out_at")
        if not isinstance(raw_ts, str) or not raw_ts.strip():
            continue
        try:
            ts = dt.datetime.fromisoformat(raw_ts.strip().replace("Z", "+00:00"))
        except ValueError:
            continue
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=dt.timezone.utc)
        age_minutes = int((now - ts).total_seconds() // 60)
        if age_minutes < threshold:
            continue
        stale.append({
            "record_id": item.get("item_id") or item.get("record_id"),
            "holder_session": item.get("checked_out_by"),
            "held_since": raw_ts,
            "age_minutes": age_minutes,
        })

    stale.sort(key=lambda r: r["age_minutes"], reverse=True)
    return _response(200, {
        "success": True, "locks": stale, "count": len(stale),
        "threshold_minutes": threshold,
    })


# ---------------------------------------------------------------------------
# ENC-TSK-967 phase 2b: DERIVED gate cards. Paused approvals and stale locks of
# the home requires-io queue read back through the escalations feed as kinds
# tool_call and stale_lock. This is a READ-TIME PROJECTION: no new writer, no new
# table; every card is marked derived=true and gets the F-10 expiry backfilled.
# Opt-in (include_derived=true or an explicit tool_call/stale_lock kind filter)
# so the default feed shape and cost (GitHub calls) are unchanged (D9).
# ---------------------------------------------------------------------------
_DERIVED_GATE_KINDS = ("tool_call", "stale_lock")


def _derived_queue_body(resp: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if resp.get("statusCode") != 200:
        return None
    try:
        body = json.loads(resp.get("body") or "{}")
    except (ValueError, TypeError):
        return None
    return body if isinstance(body, dict) else None


def _derived_gate_cards(event: Dict[str, Any], claims: Dict[str, Any],
                        kind_filter: List[str]) -> Tuple[List[Dict[str, Any]], List[str]]:
    wanted = [k for k in _DERIVED_GATE_KINDS if not kind_filter or k in kind_filter]
    cards: List[Dict[str, Any]] = []
    errors: List[str] = []
    detected = _gate_fmt(_gate_now())
    if "tool_call" in wanted:
        body = _derived_queue_body(_handle_queue_paused_approvals(event, claims))
        if body is None:
            errors.append("paused_approvals_unavailable")
        for run in (body or {}).get("runs", []):
            ref = str(run.get("run_url") or f"run:{run.get('id')}")
            cards.append({
                "id": f"DRV-PA-{run.get('id')}", "item_id": f"DRV-PA-{run.get('id')}",
                "project_id": "enceladus", "kind": "tool_call", "status": "requested",
                "derived": True, "source": "github_actions",
                "created_at": run.get("created_at") or "",
                "title": f"Paused approval: {run.get('requesting_workflow') or 'workflow run'}",
                "requestedBy": str(run.get("requesting_workflow") or ""),
                "subject": {"record_id": ref, "project": "enceladus",
                            "version": str(run.get("head_sha") or "")},
                "evidence": [{"label": "workflow run", "ref": ref}],
                "environments": run.get("environments") or [],
            })
    if "stale_lock" in wanted:
        body = _derived_queue_body(_handle_queue_stale_locks(event, claims))
        if body is None:
            errors.append("stale_locks_unavailable")
        for lock in (body or {}).get("locks", []):
            rid = str(lock.get("record_id") or "")
            if not rid:
                continue
            cards.append({
                "id": f"DRV-SL-{rid}", "item_id": f"DRV-SL-{rid}", "project_id": "",
                "kind": "stale_lock", "status": "requested", "derived": True,
                "source": "stale_checkout_monitor",
                # Regenerated per read: createdAt is the detection time, so the
                # 7d regenerate window never hides a lock that is still stale.
                "created_at": detected, "detectedAt": detected,
                "title": f"Stale lock on {rid}",
                "requestedBy": str(lock.get("holder_session") or ""),
                "heldSince": lock.get("held_since"), "ageMinutes": lock.get("age_minutes"),
                "subject": {"record_id": rid, "project": "", "version": ""},
                "evidence": [{"label": "locked record", "ref": rid}],
            })
    for card in cards:
        _escalation_gate_view(card)
    return cards, errors


def _handle_escalations_feed(event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    """GET /api/v1/coordination/escalations — io's approval queue (§5.7).

    Pending escalations carry a fresh diff + drift flag; terminal escalations
    remain browsable for audit. Cognito-only: this is the human queue view.
    """
    if not _is_cognito_session(claims):
        return _error(403, "The escalations queue requires a Cognito session (PWA, human-only).")

    params = event.get("queryStringParameters") or {}
    project_id = str(params.get("project_id") or "enceladus").strip()
    status_filter = str(params.get("status") or "").strip()
    # ENC-TSK-967 / ENC-ISS-773: state and kind filters (comma lists) and the
    # all-projects scope. Default single-project behaviour is unchanged.
    kind_filter = _gate_csv(params.get("kind"))
    state_filter = _gate_csv(params.get("state"))
    bad_kinds = [k for k in kind_filter if k not in _GATE_KINDS]
    if bad_kinds:
        return _error(400, f"Invalid kind filter {bad_kinds}. Allowed: {list(_GATE_KINDS)}")
    bad_states = [x for x in state_filter if x not in _GATE_STATES]
    if bad_states:
        return _error(400, f"Invalid state filter {bad_states}. Allowed: {list(_GATE_STATES)}")
    cross_project = (
        project_id in ("*", "_")
        or str(params.get("all_projects") or "").strip().lower() in ("1", "true", "yes")
    )

    ddb = _get_ddb()
    query_kwargs: Dict[str, Any] = {
        "TableName": TRACKER_TABLE,
        "KeyConditionExpression": "project_id = :pid AND begins_with(record_id, :prefix)",
        "ExpressionAttributeValues": {
            ":pid": _serialize(project_id),
            ":prefix": _serialize("escalation#"),
        },
    }
    if status_filter:
        query_kwargs["FilterExpression"] = "#st = :status_filter"
        query_kwargs["ExpressionAttributeNames"] = {"#st": "status"}
        query_kwargs["ExpressionAttributeValues"][":status_filter"] = _serialize(status_filter)

    escalations = []
    try:
        scan_projects = _gate_list_project_ids() if cross_project else [project_id]
        for scan_pid in scan_projects:
            query_kwargs["ExpressionAttributeValues"][":pid"] = _serialize(scan_pid)
            query_kwargs.pop("ExclusiveStartKey", None)
            project_rows: List[Dict[str, Any]] = []
            while True:
                page = ddb.query(**query_kwargs)
                project_rows.extend(_deserialize(raw) for raw in page.get("Items", []))
                last_key = page.get("LastEvaluatedKey")
                if not last_key or len(project_rows) >= 200:
                    break
                query_kwargs["ExclusiveStartKey"] = last_key
            escalations.extend(project_rows)
    except Exception as exc:
        logger.error("escalations feed query failed: %s", exc)
        return _error(500, "Failed to read escalations.")

    for escalation in escalations:
        escalation["payload"] = _escalation_payload_dict(escalation)
        _escalation_gate_view(escalation)
    derived_errors: List[str] = []
    if (str(params.get("include_derived") or "").strip().lower() in ("1", "true", "yes")
            or set(kind_filter) & set(_DERIVED_GATE_KINDS)):
        derived_cards, derived_errors = _derived_gate_cards(event, claims, kind_filter)
        escalations.extend(derived_cards)
    if kind_filter:
        escalations = [e for e in escalations if e.get("kind") in kind_filter]
    if state_filter:
        escalations = [e for e in escalations if e.get("state") in state_filter]
    for escalation in escalations:
        # An expired-but-unswept 'requested' record is not actionable: no diff,
        # not in the pending list (decide would 410 it anyway).
        if (escalation.get("status") == "requested" and not escalation.get("derived")
                and escalation.get("state") in ("pending", "snoozed")):
            target = _read_escalation_target(
                str(escalation.get("project_id") or project_id),
                str(escalation.get("target_record_id") or ""))
            escalation["diff"] = _render_escalation_diff(escalation, target)
            _escalation_bind_live_subject(escalation, target)   # ENC-TSK-R50 AC1

    escalations.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
    actionable = ("pending", "snoozed")
    pending = [e for e in escalations
               if e.get("status") == "requested" and e.get("state") in actionable]
    terminal = [e for e in escalations if e not in pending]
    feed_payload: Dict[str, Any] = {
        "success": True,
        "project_id": project_id,
        "pending": pending,
        "terminal": terminal,
        "count": len(escalations),
    }
    if derived_errors:
        feed_payload["derived_errors"] = derived_errors
    if cross_project:
        feed_payload["scope"] = "all_projects"
        # DVP-PLN-013 (E4, 2026-10-12): the all-projects mode is new in E4, so it can carry the
        # flat list the @io-kit/gates client (every shell's GateInbox) reads; the default
        # single-project shape stays exactly as before (D9).
        feed_payload["escalations"] = pending + terminal
        feed_payload["projects_scanned"] = len(scan_projects)
    return _response(200, feed_payload)


# ---------------------------------------------------------------------------
# ENC-TSK-967 (DVP-PLN-013 E4-W1.2, phase 2a): hardened decide + hash-chained log
#
# Decide keeps the ENC-FTR-121 preconditions exactly (Cognito human session,
# interactive ID token, allow-list, no MCP route) and adds, in server order:
# auth evidence/step-up proof -> no-self-review -> idempotent replay -> state
# (409) -> expiry (410) -> card etag (412 card_changed) -> subject version
# (412 subject_changed) -> candidate (422) -> callHash (409 call_changed) ->
# inputs (422) -> applier lookup (422, fail-closed) -> write-ahead log entry
# -> execute -> executed|execution_failed entry. The chain is PER-ESCALATION
# (stored on the escalation item, appended in the same conditional write as
# the status transition, seq enforced by size(decision_log)); a per-project
# head pointer is deferred. Existing clients are untouched (D9): the new
# preconditions are enforced when supplied and REQUIRED (428) only for
# records that carry an explicit non-legacy kind or proposedCalls/candidates.
#
# ENC-TSK-R50 (ENC-ISS-864): the subject version is the target's sync_version read
# when the card is rendered (_escalation_bind_live_subject), never the request's
# expected_version, so 412 subject_changed means "the record changed after you
# opened this card" and the 412 payload's card carries the fresh token. Every
# refusal is logged with its reason (_log_escalation_refusal).
# ---------------------------------------------------------------------------
_GATE_CHAIN_ZERO = "0" * 64
_ESCALATION_INPUTS_MAX_BYTES = 16 * 1024
_ESCALATION_REQUESTER_KEYS = (
    "principal", "sub", "email", "id", "user", "user_id", "agent_id",
    "session_id", "source_principal", "sourcePrincipal", "name",
)


def _gate_json_default(value: Any) -> Any:
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else str(value)
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    return str(value)


def _gate_canonical(value: Any) -> str:
    """RFC 8785-style canonical JSON for the integer/string/bool/null subset:
    sorted keys, no insignificant whitespace, UTF-8 (not \\u-escaped)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, default=_gate_json_default)


def _gate_call_hash(value: Any) -> str:
    return hashlib.sha256(_gate_canonical(value).encode("utf-8")).hexdigest()


def _gate_header(event: Dict[str, Any], name: str) -> str:
    wanted = name.lower()
    for key, val in (event.get("headers") or {}).items():
        if str(key).lower() == wanted:
            return str(val if val is not None else "").strip()
    return ""


def _gate_etag_norm(value: str) -> str:
    text = str(value or "").strip()
    if text[:2] in ("W/", "w/"):
        text = text[2:]
    return text.strip().strip('"')


def _escalation_etag(escalation: Dict[str, Any]) -> str:
    """Card etag: changes on every status transition, event append or log entry."""
    events = escalation.get("events")
    log = escalation.get("decision_log")
    basis = {
        "id": str(escalation.get("item_id") or ""),
        "status": str(escalation.get("status") or ""),
        "updated_at": str(escalation.get("updated_at") or ""),
        "events": len(events) if isinstance(events, list) else 0,
        "log": len(log) if isinstance(log, list) else 0,
    }
    return '"' + _gate_call_hash(basis)[:32] + '"'


def _escalation_decision_log(escalation: Dict[str, Any]) -> List[Dict[str, Any]]:
    raw = escalation.get("decision_log")
    if isinstance(raw, str) and raw:
        try:
            raw = json.loads(raw)
        except (ValueError, TypeError):
            raw = []
    entries = [e for e in (raw if isinstance(raw, list) else []) if isinstance(e, dict)]
    return sorted(entries, key=lambda e: int(e.get("seq") or 0))


def _escalation_log_entry(seq: int, prev_hash: str, fields: Dict[str, Any]) -> Dict[str, Any]:
    """hash = sha256(prevHash + canonicalJSON(entry without hash))."""
    entry: Dict[str, Any] = {"seq": int(seq), "prevHash": prev_hash, "at": _gate_fmt(_gate_now())}
    entry.update({k: v for k, v in fields.items() if v is not None or k == "auth_time"})
    entry["hash"] = hashlib.sha256(
        (prev_hash + _gate_canonical({k: v for k, v in entry.items() if k != "hash"})).encode("utf-8")
    ).hexdigest()
    return entry


def _verify_decision_chain(log: List[Dict[str, Any]]) -> Tuple[bool, Optional[int]]:
    """Recompute the chain; (True, None) or (False, first_bad_seq)."""
    prev = _GATE_CHAIN_ZERO
    for index, entry in enumerate(log, start=1):
        seq = int(entry.get("seq") or 0)
        body = {k: v for k, v in entry.items() if k != "hash"}
        want = hashlib.sha256((prev + _gate_canonical(body)).encode("utf-8")).hexdigest()
        if seq != index or entry.get("prevHash") != prev or entry.get("hash") != want:
            return False, index
        prev = want
    return True, None


def _gate_epoch_to_ts(value: Any) -> Optional[str]:
    try:
        if value in (None, "") or isinstance(value, bool):
            return None
        return _gate_fmt(dt.datetime.fromtimestamp(int(float(value)), dt.timezone.utc))
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def _escalation_auth_method(claims: Dict[str, Any]) -> str:
    """interactive_human for Cognito; hub_exchange:<issuer-name> for an exchanged principal."""
    if str((claims or {}).get("auth_mode") or "") == "hub_exchange":
        return str(claims.get("auth_method") or "hub_exchange:unknown")
    return "interactive_human"


class _StepUpRefusal(str):
    """Refusal text carrying the machine-readable 403 reason."""

    def __new__(cls, text: str, reason: str) -> "_StepUpRefusal":
        obj = super().__new__(cls, text)
        obj.reason = reason
        return obj


def _escalation_required_assurance(escalation: Optional[Dict[str, Any]]) -> str:
    """ES-R7: always 'aal1'. A signed-in, allow-listed approver decides any risk with
    the existing session; no step-up, fresh auth_time, max_age or passkey proof."""
    return "aal1"


def _step_up_auth_time_problem(claims: Dict[str, Any], proof: Dict[str, Any],
                               now: dt.datetime, label: str) -> str:
    """'' when the proof matches the caller's token auth_time and is fresh, else why not.
    Shared by every verifier that anchors on the token auth_time (cognito_max_age,
    keycloak_acr): the proof's auth_time must equal the token's and be <=
    ESCALATION_STEP_UP_MAX_AGE_SECONDS old. ``label`` prefixes the reason text."""
    claimed_raw = proof.get("auth_time")
    claimed = _gate_epoch_to_ts(claimed_raw)
    if claimed is None and _gate_parse_ts(claimed_raw) is not None:
        claimed = _gate_fmt(_gate_parse_ts(claimed_raw))
    token_time = _gate_epoch_to_ts(claims.get("auth_time"))
    max_age = int(os.environ.get("ESCALATION_STEP_UP_MAX_AGE_SECONDS", "300") or 300)
    parsed = _gate_parse_ts(token_time)
    if not token_time or not claimed or claimed != token_time or parsed is None:
        return f"{label} proof does not match the caller's token auth_time"
    age = (now - parsed).total_seconds()
    if age < -60 or age > max_age:
        return f"{label} proof is stale (age {int(age)}s > {max_age}s); re-authenticate"
    return ""


def _verify_proof_cognito_max_age(claims: Dict[str, Any], proof: Dict[str, Any],
                                  now: dt.datetime) -> str:
    """'' when the proof matches the caller's token auth_time and is fresh, else why not.
    Serves Cognito ID tokens and HubExchange principals (source auth_time) alike."""
    return _step_up_auth_time_problem(claims, proof, now, "cognito_max_age")


# DVP-TSK-986 (ruling E41-R7): Keycloak-native passkey step-up carried through the
# F-05 hub-exchange principal. Config is env-driven and parsed defensively once per
# distinct env value (a malformed value fails CLOSED: nothing accepted / nothing enforced
# beyond what parsed cleanly).
_HUB_PASSKEY_ACR_DEFAULT = '{"vagamod-keycloak": ["passkey"]}'
_hub_passkey_config_cache: Dict[Tuple[str, str], Tuple[Dict[str, FrozenSet[str]], FrozenSet[str]]] = {}


def _hub_passkey_config() -> Tuple[Dict[str, FrozenSet[str]], FrozenSet[str]]:
    """(source -> accepted acr values, sources that REQUIRE a keycloak_acr step-up)."""
    raw_acr = (os.environ.get("HUB_PASSKEY_ACR_JSON") or "").strip() or _HUB_PASSKEY_ACR_DEFAULT
    raw_required = os.environ.get("HUB_PASSKEY_REQUIRED_SOURCES") or ""
    cache_key = (raw_acr, raw_required)
    cached = _hub_passkey_config_cache.get(cache_key)
    if cached is not None:
        return cached
    accepted: Dict[str, FrozenSet[str]] = {}
    try:
        parsed = json.loads(raw_acr)
    except (TypeError, ValueError):
        parsed = None
        logger.warning("[WARN] HUB_PASSKEY_ACR_JSON is not valid JSON; keycloak_acr accepts nothing")
    if isinstance(parsed, dict):
        for source, values in parsed.items():
            if isinstance(values, str):
                values = [values]
            if not isinstance(source, str) or not source.strip() or not isinstance(values, (list, tuple)):
                continue
            acrs = frozenset(v for v in values if isinstance(v, str) and v.strip())
            if acrs:
                accepted[source.strip()] = acrs
    required = frozenset(part.strip() for part in raw_required.split(",") if part.strip())
    if len(_hub_passkey_config_cache) > 16:
        _hub_passkey_config_cache.clear()
    _hub_passkey_config_cache[cache_key] = (accepted, required)
    return accepted, required


def _hub_source_name(claims: Dict[str, Any]) -> str:
    """Hub source name of a hub_exchange principal ('' for any other caller)."""
    if str((claims or {}).get("auth_mode") or "") != "hub_exchange":
        return ""
    name = str(claims.get("hub_source_name") or "").strip()
    if name:
        return name
    method = str(claims.get("auth_method") or "")
    return method.split(":", 1)[1].strip() if method.startswith("hub_exchange:") else ""


def _verify_proof_keycloak_acr(claims: Dict[str, Any], proof: Dict[str, Any],
                               now: dt.datetime) -> str:
    """'' when a hub-exchanged Keycloak passkey login satisfies the step-up, else why not.

    Passes only for a hub_exchange principal whose source is in the passkey-ACR config,
    whose source-token ``acr`` is one that source's accepted values, AND whose proof
    carries the same fresh, matching auth_time as cognito_max_age. Cognito (non-hub)
    principals can never use this method."""
    if str((claims or {}).get("auth_mode") or "") != "hub_exchange":
        return "keycloak_acr proof requires a hub-exchanged principal"
    source = _hub_source_name(claims)
    accepted, _required = _hub_passkey_config()
    if not source or source not in accepted:
        return "keycloak_acr proof is not enabled for this hub source"
    if str(claims.get("acr") or "") not in accepted[source]:
        return "keycloak_acr proof requires a passkey-level authentication (acr not accepted)"
    return _step_up_auth_time_problem(claims, proof, now, "keycloak_acr")


# Verifier registry keyed by proof method (DVP-FTR-105 / ruling F-06). 'webauthn' stays a
# RESERVED slot (the io-kit signed-assertion mechanism, DVP-TSK-983); DVP-TSK-986 adds
# 'keycloak_acr' for the Keycloak passkey step-up carried by the hub-exchange principal
# (E41-R7). Nothing else changes at any call site.
_STEP_UP_VERIFIERS = {
    "cognito_max_age": _verify_proof_cognito_max_age,
    "keycloak_acr": _verify_proof_keycloak_acr,
}
_STEP_UP_RESERVED_METHODS = frozenset({"webauthn"})


def _step_up_required_hint(claims: Dict[str, Any]) -> str:
    if str((claims or {}).get("auth_mode") or "") == "hub_exchange":
        return ("this escalation requires a fresh step-up proof {method:'cognito_max_age', auth_time} "
                "or, for a Keycloak passkey sign-in, {method:'keycloak_acr', auth_time}")
    return "this escalation requires a fresh step-up proof {method:'cognito_max_age', auth_time}"


def _evidence_amr(value: Any) -> List[str]:
    sanitize = getattr(_hub_exchange, "sanitize_amr", None)
    return sanitize(value) if callable(sanitize) else []


def _escalation_auth_evidence(claims: Dict[str, Any], body: Dict[str, Any],
                              now: dt.datetime,
                              escalation: Optional[Dict[str, Any]] = None
                              ) -> Tuple[Optional[Dict[str, Any]], str]:
    """Decide-time authentication evidence recorded on every log entry.

    auth_method / auth_time / assurance are mandatory: when any cannot be
    determined the decide is refused (auth_context_incomplete) before any write.
    assurance is 'aal1' unless a verified method-tagged proof raises it to
    'aal2'. An escalation whose required assurance is step-up (requiredAuth
    'step_up', or risk high|critical) refuses a verdict without such a proof
    (step_up_required). The unverified 'step_up' method is retired
    (step_up_unverified); 'webauthn' is a reserved slot (method_not_enabled).
    'keycloak_acr' (DVP-TSK-986) is the hub-exchange Keycloak passkey proof; a hub source
    listed in HUB_PASSKEY_REQUIRED_SOURCES accepts no other method on an aal2 gate
    (passkey_required). The source token acr / amr are recorded when present.
    Fail-closed; never a silent downgrade. The failure value is a str carrying .reason.
    """
    required = _escalation_required_assurance(escalation)
    miss = "step_up_required" if required == "aal2" else "step_up_rejected"
    auth_time = _gate_epoch_to_ts(claims.get("auth_time")) or _gate_epoch_to_ts(claims.get("iat"))
    evidence: Dict[str, Any] = {
        "auth_method": _escalation_auth_method(claims), "auth_time": auth_time,
        "assurance": "aal1", "proof_method": "none",
    }
    acr_claim = claims.get("acr")
    if isinstance(acr_claim, str) and 0 < len(acr_claim) <= 64:
        evidence["acr"] = acr_claim
    amr_claim = _evidence_amr(claims.get("amr"))
    if amr_claim:
        evidence["amr"] = amr_claim
    if not all(evidence.get(k) for k in ("auth_method", "auth_time", "assurance")):
        return None, _StepUpRefusal(
            "auth_method, auth_time and assurance must all be determinable for a decision",
            "auth_context_incomplete")
    proof = body.get("stepUp")
    if proof is None:
        proof = body.get("step_up", body.get("proof"))
    if required != "aal2":  # ES-R7: always taken; a supplied proof is ignored, an absent one never blocks
        return evidence, ""
    if proof in (None, "", {}):
        if required == "aal2":
            return None, _StepUpRefusal(_step_up_required_hint(claims), "step_up_required")
        return evidence, ""
    if not isinstance(proof, dict):
        return None, _StepUpRefusal("step-up proof must be an object {method, auth_time}", miss)
    method = str(proof.get("method") or proof.get("kind") or "").strip().lower()
    if required == "aal2" and method != "keycloak_acr":
        hub_source = _hub_source_name(claims)
        if hub_source and hub_source in _hub_passkey_config()[1]:
            return None, _StepUpRefusal(
                "this source requires a passkey step-up (method keycloak_acr)", "passkey_required")
    if method == "step_up":
        return None, _StepUpRefusal(
            "the unverified 'step_up' proof method is retired; use a verifiable method",
            "step_up_unverified")
    verifier = _STEP_UP_VERIFIERS.get(method)
    if verifier is None:
        if method in _STEP_UP_RESERVED_METHODS:
            return None, _StepUpRefusal(
                f"step-up proof method {method!r} is not enabled yet", "method_not_enabled")
        return None, _StepUpRefusal(f"unsupported step-up proof method {method!r}", miss)
    problem = verifier(claims, proof, now)
    if problem:
        return None, _StepUpRefusal(problem, miss)
    evidence.update({"assurance": "aal2", "proof_method": method})
    return evidence, ""


def _escalation_barred_principals(escalation: Dict[str, Any]) -> Set[str]:
    """Principals who must not decide: requester, source principal, distinct_from."""
    out: Set[str] = set()

    def collect(value: Any, depth: int = 0) -> None:
        if isinstance(value, str):
            text = value.strip().lower()
            if text:
                out.add(text)
        elif depth < 3 and isinstance(value, dict):
            for key in _ESCALATION_REQUESTER_KEYS:
                if key in value:
                    collect(value[key], depth + 1)
        elif depth < 3 and isinstance(value, (list, tuple, set)):
            for item in value:
                collect(item, depth + 1)

    for key in ("requested_by", "requestedBy", "source_principal", "sourcePrincipal", "distinct_from"):
        collect(escalation.get(key))
    return out


def _escalation_decider_principals(claims: Dict[str, Any], decider: str) -> Set[str]:
    values = (decider, claims.get("email"), claims.get("sub"), claims.get("cognito:username"))
    return {str(v).strip().lower() for v in values if v and str(v).strip()}


def _gate_validate_schema(value: Any, schema: Any, path: str = "$", depth: int = 0) -> List[str]:
    """Small JSON-Schema subset (type, enum, const, required, properties,
    additionalProperties=false, items, min/max Length|Items|imum, pattern).
    Unknown keywords are ignored; this is input validation, not a full validator."""
    if not isinstance(schema, dict) or depth > 8:
        return []
    errors: List[str] = []
    types = schema.get("type")
    if types is not None:
        names = types if isinstance(types, list) else [types]

        def _ok(name: str) -> bool:
            if name == "string":
                return isinstance(value, str)
            if name == "boolean":
                return isinstance(value, bool)
            if name == "integer":
                return isinstance(value, int) and not isinstance(value, bool) or (
                    isinstance(value, Decimal) and value == value.to_integral_value())
            if name == "number":
                return isinstance(value, (int, float, Decimal)) and not isinstance(value, bool)
            if name == "object":
                return isinstance(value, dict)
            if name == "array":
                return isinstance(value, list)
            if name == "null":
                return value is None
            return True
        if not any(_ok(str(n)) for n in names):
            return [f"{path}: expected type {names}"]
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: not one of the allowed values")
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: must equal the constant")
    if isinstance(value, str):
        if "minLength" in schema and len(value) < int(schema["minLength"]):
            errors.append(f"{path}: shorter than minLength")
        if "maxLength" in schema and len(value) > int(schema["maxLength"]):
            errors.append(f"{path}: longer than maxLength")
        if schema.get("pattern"):
            try:
                if not re.search(str(schema["pattern"]), value):
                    errors.append(f"{path}: does not match pattern")
            except re.error:
                pass
    if isinstance(value, (int, float, Decimal)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: below minimum")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: above maximum")
    if isinstance(value, dict):
        for name in schema.get("required") or []:
            if name not in value:
                errors.append(f"{path}.{name}: required")
        props = schema.get("properties") or {}
        for name, sub in props.items():
            if name in value:
                errors.extend(_gate_validate_schema(value[name], sub, f"{path}.{name}", depth + 1))
        if schema.get("additionalProperties") is False:
            for name in value:
                if name not in props:
                    errors.append(f"{path}.{name}: additional property not allowed")
    if isinstance(value, list):
        if "minItems" in schema and len(value) < int(schema["minItems"]):
            errors.append(f"{path}: fewer than minItems")
        if "maxItems" in schema and len(value) > int(schema["maxItems"]):
            errors.append(f"{path}: more than maxItems")
        if isinstance(schema.get("items"), dict):
            for idx, item in enumerate(value):
                errors.extend(_gate_validate_schema(item, schema["items"], f"{path}[{idx}]", depth + 1))
    return errors


def _escalation_json_attr(escalation: Dict[str, Any], key: str) -> Any:
    raw = escalation.get(key)
    if isinstance(raw, str) and raw:
        try:
            return json.loads(raw)
        except (ValueError, TypeError):
            return None
    return raw


def _escalation_is_strict(escalation: Dict[str, Any]) -> bool:
    """Non-legacy records (explicit kind other than 'escalation', or carrying
    proposedCalls/candidates) REQUIRE If-Match + Idempotency-Key (428)."""
    kind = str(escalation.get("kind") or "")
    return bool((kind and kind != "escalation")
                or escalation.get("proposedCalls") or escalation.get("candidates"))


# DVP-PLN-013 ruling E4-R25: producer-executes. A tool_call / reconciliation / drift / notice
# card created by a producer (think, vagamod, coach: source_principal set, no mutation_type)
# carries no hub-side action; approving it records the verdict and the producer executes the
# chosen call ONCE keyed by the escalation id. Without this, approve was refused 422
# unsupported_subject_type (fail-closed lookup) and producer cards could never be cleared.
_PRODUCER_DELEGATED_SUBJECT = "producer_delegated"
_PRODUCER_DELEGATED_KINDS = frozenset({"tool_call", "reconciliation", "drift", "notice"})


def _escalation_subject_type(escalation: Dict[str, Any]) -> str:
    subject = _escalation_json_attr(escalation, "subject")
    subject_type = str(
        escalation.get("subject_type")
        or (subject.get("type") if isinstance(subject, dict) else "")
        or escalation.get("mutation_type") or ""
    ).strip()
    if (subject_type in ("", _PRODUCER_DELEGATED_SUBJECT)
            and str(escalation.get("kind") or "").strip() in _PRODUCER_DELEGATED_KINDS
            and not escalation.get("mutation_type")
            and (escalation.get("source_principal") or escalation.get("sourcePrincipal"))):
        return _PRODUCER_DELEGATED_SUBJECT
    return subject_type


def _escalation_call_basis(escalation: Dict[str, Any], chosen: Optional[Dict[str, Any]]) -> Tuple[Any, str]:
    """(basis, stored_hash). Chosen candidate's call, else proposedCalls, else
    the legacy {mutation_type, target_record_id, payload} triple."""
    if chosen is not None:
        basis = chosen.get("call", chosen.get("proposedCall", chosen))
        return basis, str(chosen.get("callHash") or escalation.get("callHash") or "")
    proposed = _escalation_json_attr(escalation, "proposedCalls")
    if proposed:
        return proposed, str(escalation.get("callHash") or "")
    return ({"mutation_type": escalation.get("mutation_type"),
             "target_record_id": escalation.get("target_record_id"),
             "payload": _escalation_payload_dict(escalation)}, str(escalation.get("callHash") or ""))


# Pluggable applier registry keyed by subject.type (E4-R12). An applier is
# fn(project_id, escalation_id, escalation, decider, body) -> a result dict
# carrying _status_code / status / result / error (the tracker apply shape).
# Unknown subject types are refused fail-closed (DVP-TSK-968 registers recipes).
_ESCALATION_APPLIERS: Dict[str, Callable[..., Dict[str, Any]]] = {}


def register_escalation_applier(subject_type: str, applier: Callable[..., Dict[str, Any]],
                                replace: bool = False) -> None:
    key = str(subject_type or "").strip()
    if not key or not callable(applier):
        raise ValueError("subject_type and a callable applier are required")
    if key in _ESCALATION_APPLIERS and not replace:
        raise ValueError(f"applier already registered for subject type {key!r}")
    _ESCALATION_APPLIERS[key] = applier


def _apply_escalation_via_tracker(project_id: str, escalation_id: str,
                                  escalation: Dict[str, Any], decider: str,
                                  body: Dict[str, Any]) -> Dict[str, Any]:
    return _invoke_tracker_mutation_api(
        "POST",
        f"/api/v1/tracker/{project_id}/escalation/{escalation_id}/apply",
        body={"write_source": {"provider": f"io:{decider}", "channel": "coordination_api"}},
    )


for _legacy_subject_type in ("deploy_arc_change", "direct_state_override", "delivery_lease", "repo_add"):  # delivery_lease: ENC-TSK-T66-0A; repo_add: ENC-TSK-U34
    register_escalation_applier(_legacy_subject_type, _apply_escalation_via_tracker)


def _apply_recipe_version_escalation(project_id: str, escalation_id: str,
                                     escalation: Dict[str, Any], decider: str,
                                     body: Dict[str, Any]) -> Dict[str, Any]:
    """DVP-TSK-968 applier for subject.type recipe_version (publish / retire).

    Delegates to the tracker recipe service, which re-reads the escalation and applies only
    an approved decision that names this exact recipe version and content hash.
    """
    subject = _escalation_json_attr(escalation, "subject")
    rec_id = str(subject.get("record_id") or "") if isinstance(subject, dict) else ""
    if not rec_id:
        return {"_status_code": 422, "status": "failed",
                "error": "recipe_version escalation has no subject.record_id."}
    return _invoke_tracker_mutation_api(
        "POST", f"/api/v1/tracker/{project_id}/recipe/{rec_id}/apply",
        body={"escalation_id": escalation_id, "decider": decider,
              "write_source": {"provider": f"io:{decider}", "channel": "coordination_api"}},
    )


register_escalation_applier("recipe_version", _apply_recipe_version_escalation)


def _apply_recipe_run_step_escalation(project_id: str, escalation_id: str,
                                      escalation: Dict[str, Any], decider: str,
                                      body: Dict[str, Any]) -> Dict[str, Any]:
    """DVP-TSK-968 part B applier for subject.type recipe_run_step (a recipe run's human gate).

    Approve binds decision.inputs as $<gate>.inputs / $<gate>.decision and continues the next
    segment; the recipe service re-reads the escalation and refuses anything not bound to the open gate.
    """
    subject = _escalation_json_attr(escalation, "subject")
    run_id = str(subject.get("record_id") or "") if isinstance(subject, dict) else ""
    if not run_id:
        return {"_status_code": 422, "status": "failed",
                "error": "recipe_run_step escalation has no subject.record_id."}
    inputs = body.get("inputs") if isinstance(body, dict) else None
    return _invoke_tracker_mutation_api(
        "POST", f"/api/v1/tracker/{project_id}/recipe-run/{run_id}/apply",
        body={"escalation_id": escalation_id, "decider": decider, "inputs": inputs if isinstance(inputs, dict) else None,
              "write_source": {"provider": f"io:{decider}", "channel": "coordination_api"}},
    )


register_escalation_applier("recipe_run_step", _apply_recipe_run_step_escalation)


def _apply_producer_delegated_escalation(project_id: str, escalation_id: str,
                                         escalation: Dict[str, Any], decider: str,
                                         body: Dict[str, Any]) -> Dict[str, Any]:
    """E4-R25 applier: the hub runs nothing; execution is delegated to the producer."""
    source = str(escalation.get("source_principal") or escalation.get("sourcePrincipal") or "producer")
    return {"_status_code": 200, "status": "delegated",
            "result": {"executed": False, "delegated_to": source, "idempotency_key": escalation_id}}


register_escalation_applier(_PRODUCER_DELEGATED_SUBJECT, _apply_producer_delegated_escalation)


def _append_escalation_log_entry(project_id: str, escalation_id: str,
                                 prev_entry: Dict[str, Any], fields: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Append the post-execution entry; seq enforced by size(decision_log)."""
    entry = _escalation_log_entry(int(prev_entry["seq"]) + 1, str(prev_entry["hash"]), fields)
    try:
        _get_ddb().update_item(
            TableName=TRACKER_TABLE,
            Key={"project_id": _serialize(project_id),
                 "record_id": _serialize(f"escalation#{escalation_id}")},
            UpdateExpression="SET write_kind = :wk, decision_log = list_append(decision_log, :entry)",
            ConditionExpression="attribute_exists(record_id) AND size(decision_log) = :n",
            ExpressionAttributeValues={":wk": {"S": "governed"}, ":entry": _serialize([entry]),
                                       ":n": _serialize(int(prev_entry["seq"]))},
        )
        return entry
    except Exception as exc:  # noqa: BLE001 — the decided entry is already durable
        logger.error("escalation log append failed (%s %s): %s", escalation_id, fields.get("event"), exc)
        return None


def _escalation_replay_receipt(escalation: Dict[str, Any], prior: Dict[str, Any],
                               log: List[Dict[str, Any]]) -> Dict[str, Any]:
    verdict = str(prior.get("verdict") or "")
    actor = prior.get("actor") if isinstance(prior.get("actor"), dict) else {}
    executed = next((e for e in log if e.get("event") in ("executed", "execution_failed")
                     and e.get("idempotencyKey") == prior.get("idempotencyKey")), None)
    receipt: Dict[str, Any] = {
        "success": True,
        "escalation_id": str(escalation.get("item_id") or ""),
        "status": str(escalation.get("status") or ""),
        "idempotent_replay": True,
        "decision": verdict,
        "decision_entry": {"seq": prior.get("seq"), "hash": prior.get("hash")},
        "decision_log_head": log[-1].get("hash") if log else None,
    }
    receipt["approved_by" if verdict == "approve" else "denied_by"] = actor.get("id")
    if executed is not None:
        receipt["executed"] = executed.get("result")
    return receipt


def _record_escalation_decision(
    project_id: str, escalation_id: str, new_status: str, actor: str,
    approved_by: Optional[Dict[str, str]] = None, guidance_note: str = "",
    log_entry: Optional[Dict[str, Any]] = None,
    decision_record: Optional[Dict[str, Any]] = None,
    expected_updated_at: Optional[str] = None,
) -> bool:
    """Conditionally walk requested→{approved|denied|denied_with_guidance},
    appending the §11.2 event. Returns False when the race guard loses.

    ENC-TSK-967: when log_entry is given, the write-ahead 'decided' entry is
    appended to decision_log in the SAME conditional write (seq enforced by
    size(decision_log)); expected_updated_at pins the card etag atomically.
    """
    now = _now_z()
    event_entry: Dict[str, Any] = {"event_type": new_status, "at": now, "actor": actor}
    if guidance_note:
        event_entry["guidance_note"] = guidance_note
    update_parts = [
        "#st = :new_status",
        "updated_at = :now",
        "#ev = list_append(if_not_exists(#ev, :empty), :event)",
    ]
    names = {"#st": "status", "#ev": "events"}
    values: Dict[str, Any] = {
        ":new_status": _serialize(new_status),
        ":requested": _serialize("requested"),
        ":now": _serialize(now),
        ":empty": _serialize([]),
        ":event": _serialize([event_entry]),
    }
    condition = "attribute_exists(record_id) AND #st = :requested"
    if approved_by is not None:
        update_parts.append("approved_by = :approved_by")
        values[":approved_by"] = _serialize(approved_by)
    if guidance_note:
        update_parts.append("guidance_note = :guidance_note")
        values[":guidance_note"] = _serialize(guidance_note)
    if log_entry is not None:
        update_parts.append("decision_log = list_append(if_not_exists(decision_log, :empty), :log_entry)")
        values[":log_entry"] = _serialize([log_entry])
        seq = int(log_entry.get("seq") or 1)
        if seq <= 1:
            condition += " AND attribute_not_exists(decision_log)"
        else:
            condition += " AND size(decision_log) = :log_n"
            values[":log_n"] = _serialize(seq - 1)
    if decision_record is not None:
        update_parts.append("#dec = :decision_record")
        names["#dec"] = "decision"
        values[":decision_record"] = _serialize(decision_record)
    update_parts.append("write_kind = :wk")  # ENC-TSK-S47-0B: governed write (stream filter key)
    values[":wk"] = {"S": "governed"}
    if expected_updated_at:
        condition += " AND updated_at = :expected_updated_at"
        values[":expected_updated_at"] = _serialize(expected_updated_at)
    try:
        _get_ddb().update_item(
            TableName=TRACKER_TABLE,
            Key={
                "project_id": _serialize(project_id),
                "record_id": _serialize(f"escalation#{escalation_id}"),
            },
            UpdateExpression="SET " + ", ".join(update_parts),
            ConditionExpression=condition,
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
        )
        return True
    except Exception as exc:
        code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
        if code == "ConditionalCheckFailedException":
            return False
        raise


def _log_escalation_refusal(
    project_id: str, escalation_id: str, decision: str,
    event: Dict[str, Any], resp: Dict[str, Any],
) -> None:
    """ENC-TSK-R50 AC7: one structured WARNING per refused decision.

    Carries ids, verdict, status, reason and code, plus the client and live subject
    versions on a subject_changed refusal. Never a token, claim, email or request body.
    """
    try:
        out = json.loads(resp.get("body") or "{}")
    except (ValueError, TypeError):
        out = {}
    out = out if isinstance(out, dict) else {}
    line: Dict[str, Any] = {
        "escalation_id": escalation_id,
        "project_id": project_id,
        "verdict": decision,
        "status": int(resp.get("statusCode") or 0),
        "reason": str(out.get("reason") or ""),
        "code": str((out.get("error_envelope") or {}).get("code") or ""),
    }
    if line["reason"] == "subject_changed":
        try:
            sent = json.loads(event.get("body") or "{}")
        except (ValueError, TypeError):
            sent = {}
        sent = sent if isinstance(sent, dict) else {}
        line["client_subject_version"] = str(sent.get("subject_version", sent.get("subjectVersion")) or "")
        line["live_subject_version"] = str(out.get("subject_version") or "")
    logger.warning("escalation decision refused %s", json.dumps(line, sort_keys=True))


def _decision_origins() -> Set[str]:
    """Origins this plane lets decide: the app's own (APP_BASE_URL), CORS_ORIGIN and the hub shells.

    APP_BASE_URL is the plane's web app address. CORS_ORIGIN alone is not enough: a stack may
    carry an older override that is not the address the app is served from.
    """
    own = {CORS_ORIGIN.rstrip("/")}
    app = str(os.environ.get("APP_BASE_URL") or "").strip()
    if app.startswith("https://"):
        host = app[len("https://"):].split("/", 1)[0].strip()
        if host and "@" not in host:
            own.add(f"https://{host}")
    if _hub_exchange is None:
        return own
    return _hub_exchange.shell_origins(own)


def _decision_request_guard(event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """ENC-TSK-U13 / ENC-ISS-961: refuse a cross-site forged decision before anything is read.

    The session cookie authenticates these routes, so the request
    itself has to show it was not an HTML form post. A form cannot send application/json;
    a script on another site needs a CORS preflight to do it. Returns the refusal, or None.
    """
    content_type = _gate_header(event, "Content-Type").split(";", 1)[0].strip().lower()
    if content_type != "application/json":
        return _error(415, "Content-Type must be application/json.", reason="content_type_required")
    origin = _gate_header(event, "Origin").rstrip("/")
    present = any(str(k).lower() == "origin" for k in (event.get("headers") or {}))
    allowed = present and origin in _decision_origins()
    cross_site = _gate_header(event, "Sec-Fetch-Site").lower() == "cross-site"
    if (present or cross_site) and not allowed:
        return _error(403, "This origin may not decide.", reason="origin_not_allowed")
    return None


def _cookie_write_refusal(event: Dict[str, Any], claims: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """ENC-TSK-U15 / ENC-ISS-963: refuse a cross-site forged write on a cookie session, or None."""
    method, path = _path_method(event)
    cookie = (claims or {}).get("_credential_source") == "cookie"
    refused = cookie_write_guard.check(method, event.get("headers"), _decision_origins(), cookie)
    if refused is None:
        return None
    status, reason, message = refused
    logger.warning("cookie write refused method=%s path=%s reason=%s", method, path, reason)
    return _error(status, message, reason=reason)


def _handle_escalation_decision(
    project_id: str, escalation_id: str, decision: str,
    event: Dict[str, Any], claims: Dict[str, Any],
) -> Dict[str, Any]:
    """POST /api/v1/coordination/escalations/{projectId}/{escalationId}/approve|deny.

    Decides through _decide_escalation and logs every refusal (ENC-TSK-R50 AC7):
    before R50 a 4xx left only the route line in CloudWatch (ENC-ISS-864).
    """
    resp = _decide_escalation(project_id, escalation_id, decision, event, claims)
    if int(resp.get("statusCode") or 0) >= 400:
        _log_escalation_refusal(project_id, escalation_id, decision, event, resp)
    return resp


def _decide_escalation(
    project_id: str, escalation_id: str, decision: str,
    event: Dict[str, Any], claims: Dict[str, Any],
) -> Dict[str, Any]:
    """Decide one escalation (approve|deny); see _handle_escalation_decision.

    Non-delegable (§6): Cognito human session only. Approve stamps approved_by
    and drives applyEscalatedMutation; if the applier invoke fails, the
    approval remains durable (status=approved) and the idempotent apply route
    can be re-driven — the agent never resubmits the mutation.

    If-Match has two layers. Layer one is the escalation etag the human saw
    (412 card_changed). Layer two is the subject version: the client echoes
    card.subject.version, which the hub binds to the target's live sync_version
    when it renders the card (ENC-TSK-R50). A mismatch means the record was
    written after the card was rendered, so it is refused 412 subject_changed and
    nothing runs. The 412 payload's card is re-rendered with the fresh token, so
    one re-render then approve succeeds. Filing-time drift (expected_version) is
    informational only (diff.filed_against). Deny never checks the subject.
    """
    if not _is_cognito_session(claims):
        return _error(403, (
            "Escalation approval/denial requires a Cognito session (human-only). "
            "Agent, SCI, and internal-key credentials are structurally rejected."
        ))

    # ENC-TSK-M12 / ENC-ISS-501: structural principal-type gate. Only an
    # interactive human Cognito ID token (token_use=id, human app client,
    # non-machine email domain) may reach the allowlist check at all --
    # access tokens, client_credentials/M2M grants, and machine-operated
    # Cognito users (e.g. terminal-agent@enceladus.internal) are rejected
    # here regardless of allowlist contents.
    if not _is_human_cognito_principal(claims):
        logger.warning(
            "escalation decision rejected: non-human principal "
            "(token_use=%r, aud=%r, client_id=%r, email=%r, escalation_id=%s, project_id=%s)",
            claims.get("token_use"), claims.get("aud"), claims.get("client_id"),
            claims.get("email"), escalation_id, project_id,
        )
        return _error(403, (
            "Escalation approval/denial requires an interactive human Cognito "
            "ID token. Machine principals (access tokens, client_credentials/M2M "
            "grants, machine-operated Cognito users) are structurally rejected."
        ))

    # ENC-TSK-L92 / ENC-ISS-501: _is_cognito_session alone is insufficient --
    # it is a fail-open blocklist, not a positive human check. Require the
    # decider's email to be explicitly present in the Console-only allowlist.
    if not _is_allowlisted_escalation_decider(claims):
        logger.warning(
            "escalation decision rejected: decider email %r not on approver allowlist "
            "(escalation_id=%s, project_id=%s)",
            claims.get("email"), escalation_id, project_id,
        )
        return _error(403, (
            "Escalation approval/denial requires an explicitly allowlisted decider "
            "email. This identity is not on the escalation approver allowlist."
        ))

    try:
        body = json.loads(event.get("body") or "{}")
    except (ValueError, TypeError):
        body = {}
    if not isinstance(body, dict):
        body = {}

    escalation = _read_escalation_item(project_id, escalation_id)
    if escalation is None:
        return _error(404, f"Escalation not found: {escalation_id}")
    now = _gate_now()
    decider = _resolve_decider_identity(claims)
    actor = str(claims.get("sub") or decider)
    verdict = "approve" if decision == "approve" else "deny"
    kind = str(escalation.get("kind") or "escalation")
    strict = _escalation_is_strict(escalation)

    # (1) auth evidence: auth_method / auth_time / assurance + step-up proof.
    evidence, proof_error = _escalation_auth_evidence(claims, body, now, escalation)
    if evidence is None:
        return _error(403, str(proof_error),
                      reason=getattr(proof_error, "reason", "step_up_rejected"))

    # (2) no-self-review: the decider differs from requestedBy, the source
    # principal and every principal in distinct_from.
    clash = sorted(_escalation_decider_principals(claims, decider)
                   & _escalation_barred_principals(escalation))
    if clash:
        return _error(403, (
            "No self-review: the decider principal matches the requester / "
            "distinct_from set for this escalation."
        ), reason="self_review")

    log = _escalation_decision_log(escalation)
    chain_ok, bad_seq = _verify_decision_chain(log)
    if not chain_ok:
        return _error(409, (
            f"Escalation {escalation_id} decision log failed chain verification at "
            f"seq {bad_seq}; refusing to extend it."), reason="log_integrity")

    idem_key = (_gate_header(event, "Idempotency-Key")
                or str(body.get("idempotencyKey") or body.get("idempotency_key") or "").strip())
    subject_version = body.get("subject_version", body.get("subjectVersion"))
    # DVP-TSK-B18: the feed view backfills subject.version "" on legacy records that carry none
    # (DVP-TSK-A38) and the kit echoes it back on decide; "" means "no version seen", not a version
    # to compare (else every legacy approve is 412 subject_changed). Strict records still need one (428).
    if isinstance(subject_version, str) and not subject_version.strip():
        subject_version = None
    candidate_id = str(body.get("candidateId") or body.get("candidate_id") or "").strip()
    client_call_hash = str(body.get("callHash") or body.get("call_hash") or "").strip().lower()
    guidance_note = str(body.get("guidance_note") or "").strip()
    if verdict == "deny" and not guidance_note:
        # ENC-ISS-A47: gates.schema DecideRequest carries the text of a deny as `reason` (required there).
        guidance_note = str(body.get("reason") or "").strip()
    inputs = body.get("inputs")
    payload_hash = _gate_call_hash({
        "verdict": verdict, "candidateId": candidate_id, "callHash": client_call_hash,
        "subject_version": None if subject_version is None else str(subject_version),
        "inputs": inputs, "note": guidance_note, "proof": evidence["proof_method"],
    })

    # (4) idempotency: a repeat of the same key returns the first result and
    # performs no second write. Evaluated ahead of the state check so a
    # replay of an already-decided escalation is 200, not 409.
    if idem_key:
        prior = next((e for e in log if e.get("event") == "decided"
                      and e.get("idempotencyKey") == idem_key), None)
        if prior is not None:
            if prior.get("payloadHash") != payload_hash:
                return _error(422, "Idempotency-Key was already used with a different payload.",
                              reason="idempotency_key_reused")
            return _response(200, _escalation_replay_receipt(escalation, prior, log))

    # (3) state.
    current_status = str(escalation.get("status") or "")
    if current_status != "requested":
        return _error(409, (
            f"Escalation {escalation_id} is '{current_status}'; only 'requested' "
            "escalations can be decided."
        ), status=current_status, decision_log_head=log[-1].get("hash") if log else None)
    # ENC-TSK-967 (F-10): FAIL-CLOSED -- an expired escalation (stored or
    # backfilled expiresAt) can be neither approved nor denied, and no applier
    # call is made. The tracker_mutation sweeper moves it to its terminal state.
    expiry = _escalation_expiry_info(escalation)
    if expiry["expired"]:
        return _error(
            410,
            f"Escalation {escalation_id} expired at {expiry['expiresAt']}; expired "
            "escalations cannot be decided (F-10 fail-closed). File a new escalation.",
            escalation_id=escalation_id,
            state="superseded" if expiry["onExpire"] == "regenerate" else "expired",
            expiresAt=expiry["expiresAt"],
            onExpire=expiry["onExpire"],
        )

    target_cache: Dict[str, Optional[Dict[str, Any]]] = {}

    def _target() -> Optional[Dict[str, Any]]:
        if "item" not in target_cache:
            tid = str(escalation.get("target_record_id") or "")
            target_cache["item"] = _read_escalation_target(project_id, tid) if tid else None
        return target_cache["item"]

    def _card() -> Dict[str, Any]:
        # The re-rendered card a 412 hands back: same view as the feed, live subject token included.
        view = dict(escalation)
        view["payload"] = _escalation_payload_dict(escalation)
        _escalation_gate_view(view)
        if str(view.get("target_record_id") or "").strip():
            view["diff"] = _render_escalation_diff(view, _target())
            _escalation_bind_live_subject(view, _target())
        return view

    # (5) layer one of If-Match: the escalation etag the human saw.
    current_etag = _escalation_etag(escalation)
    if_match = _gate_header(event, "If-Match") or str(body.get("ifMatch") or body.get("if_match") or "").strip()
    if strict and not if_match:
        return _error(428, "If-Match (escalation etag) is required to decide this escalation.",
                      reason="precondition_required", etag=current_etag)
    if strict and not idem_key:
        return _error(428, "Idempotency-Key is required to decide this escalation.",
                      reason="precondition_required", etag=current_etag)
    if if_match and if_match != "*" and _gate_etag_norm(if_match) != _gate_etag_norm(current_etag):
        return _error(412, "Escalation changed since it was rendered; re-render and retry.",
                      reason="card_changed", etag=current_etag, card=_card())

    chosen: Optional[Dict[str, Any]] = None
    subject_current: Optional[str] = None
    call_hash = ""
    if verdict == "approve":
        # (6) layer two of If-Match: the subject record's version.
        target_id = str(escalation.get("target_record_id") or "")
        if target_id:
            target = _target()
            raw_version = None if target is None else target.get("sync_version", target.get("version"))
            subject_current = None if raw_version is None else str(raw_version)
            if strict and subject_version is None:
                return _error(428, "subject_version is required to approve this escalation.",
                              reason="precondition_required", etag=current_etag)
            if subject_version is not None and (
                    subject_current is None or str(subject_version) != subject_current):
                return _error(412, "The subject record changed since it was rendered; "
                              "no call was made.", reason="subject_changed",
                              etag=current_etag, subject_version=subject_current, card=_card())
        # (8) candidate selection.
        candidates = _escalation_json_attr(escalation, "candidates")
        if isinstance(candidates, list) and candidates:
            by_id = {str(c.get("id") or c.get("candidateId") or ""): c
                     for c in candidates if isinstance(c, dict)}
            chosen = by_id.get(candidate_id) if candidate_id else None
            if chosen is None:
                return _error(422, "Approving requires candidateId from candidates[].",
                              reason="candidate_required", candidates=sorted(k for k in by_id if k))
        # (7) callHash: recomputed from the record now; must match the stored
        # hash and the hash the human saw.
        basis, stored_hash = _escalation_call_basis(escalation, chosen)
        call_hash = _gate_call_hash(basis)
        if stored_hash and stored_hash.lower() != call_hash:
            return _error(409, "The proposed call no longer matches its stored callHash.",
                          reason="call_changed", etag=current_etag)
        if client_call_hash and client_call_hash != call_hash:
            return _error(409, "callHash does not match the call being approved.",
                          reason="call_changed", etag=current_etag, callHash=call_hash)
        if strict and not client_call_hash:
            return _error(428, "callHash is required to approve this escalation.",
                          reason="precondition_required", etag=current_etag, callHash=call_hash)

    # (8b) inputs, validated against inputs_schema when present.
    schema = _escalation_json_attr(escalation, "inputs_schema")
    if inputs is not None and not isinstance(inputs, dict):
        return _error(422, "inputs must be an object.", reason="inputs_invalid")
    if inputs is not None and len(_gate_canonical(inputs).encode("utf-8")) > _ESCALATION_INPUTS_MAX_BYTES:
        return _error(422, "inputs exceed the 16KB limit.", reason="inputs_invalid")
    if isinstance(schema, dict) and schema and (verdict == "approve" or inputs is not None):
        problems = _gate_validate_schema(inputs if inputs is not None else {}, schema)
        if problems:
            return _error(422, "inputs failed inputs_schema validation.",
                          reason="inputs_invalid", errors=problems[:20])

    # Fail-closed applier lookup: an unknown subject type is refused BEFORE
    # any write (deny executes nothing and is unaffected).
    applier = None
    if verdict == "approve":
        subject_type = _escalation_subject_type(escalation)
        applier = _ESCALATION_APPLIERS.get(subject_type)
        if applier is None:
            return _error(422, f"No applier is registered for subject type {subject_type!r}; "
                          "refused fail-closed.", reason="unsupported_subject_type",
                          subject_type=subject_type)

    # (9) write-ahead: the 'decided' entry lands in the same conditional write
    # as the status transition, BEFORE the call executes.
    prev_hash = log[-1]["hash"] if log else _GATE_CHAIN_ZERO
    chain_fields: Dict[str, Any] = {
        "cardId": escalation_id, "kind": kind,
        "actor": {"id": decider, "sub": str(claims.get("sub") or ""), "type": "human",
                  "authLevel": "step_up" if evidence["assurance"] == "aal2" else "interactive_human"},
        "subject": {"recordId": str(escalation.get("target_record_id") or ""),
                    "project": project_id, "version": subject_current or ""},
        "callHash": call_hash or None, "cardEtag": current_etag,
        "idempotencyKey": idem_key or None,
        "auth_method": evidence["auth_method"], "auth_time": evidence["auth_time"],
        "assurance": evidence["assurance"], "proof_method": evidence["proof_method"],
    }
    for key in ("acr", "amr"):   # DVP-TSK-986: source-token context, recorded when present
        if evidence.get(key):
            chain_fields[key] = evidence[key]
    decided_entry = _escalation_log_entry(len(log) + 1, prev_hash, dict(
        chain_fields, event="decided", verdict=verdict, payloadHash=payload_hash,
        candidateId=candidate_id or None, note=guidance_note or None))
    decision_record: Dict[str, Any] = {
        "decision": verdict, "decider": decider, "decidedAt": decided_entry["at"],
        "auth_method": evidence["auth_method"], "auth_time": evidence["auth_time"],
        "assurance": evidence["assurance"], "proof_method": evidence["proof_method"],
        "seq": decided_entry["seq"], "prevHash": prev_hash, "hash": decided_entry["hash"],
    }
    for key, val in (("callHash", call_hash), ("idempotencyKey", idem_key),
                     ("note", guidance_note), ("candidateId", candidate_id),
                     ("acr", evidence.get("acr")), ("amr", evidence.get("amr"))):
        if val:
            decision_record[key] = val
    if inputs is not None:
        decision_record["inputs"] = inputs
    expected_updated_at = str(escalation.get("updated_at") or "") if if_match else None
    chain_summary = {"seq": decided_entry["seq"], "hash": decided_entry["hash"],
                     "auth_method": evidence["auth_method"], "auth_time": evidence["auth_time"],
                     "assurance": evidence["assurance"], "proof_method": evidence["proof_method"]}

    if verdict == "approve":
        approved_by = {
            "sub": str(claims.get("sub") or ""),
            "email": str(claims.get("email") or ""),
        }
        if not _record_escalation_decision(
            project_id, escalation_id, "approved", actor, approved_by=approved_by,
            log_entry=decided_entry, decision_record=decision_record,
            expected_updated_at=expected_updated_at,
        ):
            return _error(409, "Escalation was decided concurrently; refresh the queue.")

        # (10) execute through the registered applier.
        apply_result: Dict[str, Any] = {}
        apply_error = ""
        status_code = 0
        try:
            apply_result = applier(project_id, escalation_id, escalation, decider, body)
            status_code = int(apply_result.get("_status_code") or 0)
            if status_code >= 400:
                apply_error = str(apply_result.get("error") or f"apply returned HTTP {status_code}")
        except Exception as exc:
            logger.error("escalation apply invoke failed: %s", exc)
            apply_error = str(exc)

        # (11) record the outcome (the decided entry is already durable).
        outcome = {"status": status_code or 500}
        if apply_result.get("result") is not None and not apply_error:
            outcome["resultRef"] = escalation_id
        executed_entry = _append_escalation_log_entry(
            project_id, escalation_id, decided_entry, dict(
                chain_fields, event="execution_failed" if apply_error else "executed",
                verdict="approve", result=outcome))
        head = (executed_entry or decided_entry)["hash"]

        if apply_error:
            return _response(200, {
                "success": True,
                "escalation_id": escalation_id,
                "status": "approved",
                "applied": False,
                "approved_by": decider,
                "apply_error": apply_error,
                "retry": (
                    f"POST /api/v1/tracker/{project_id}/escalation/{escalation_id}/apply "
                    "(idempotent; applies only while status=approved and applied_at unset)"
                ),
                "decision_entry": chain_summary,
                "decision_log_head": head,
            })
        return _response(200, {
            "success": True,
            "escalation_id": escalation_id,
            "status": str(apply_result.get("status") or "applied"),
            "applied": str(apply_result.get("status") or "applied") == "applied",
            "approved_by": decider,
            "apply_result": apply_result.get("result"),
            "decision_entry": chain_summary,
            "decision_log_head": head,
        })

    new_status = "denied_with_guidance" if guidance_note else "denied"
    if not _record_escalation_decision(
        project_id, escalation_id, new_status, actor, guidance_note=guidance_note,
        log_entry=decided_entry, decision_record=decision_record,
        expected_updated_at=expected_updated_at,
    ):
        return _error(409, "Escalation was decided concurrently; refresh the queue.")
    return _response(200, {
        "success": True,
        "escalation_id": escalation_id,
        "status": new_status,
        "denied_by": decider,
        "guidance_note": guidance_note,
        "decision_entry": chain_summary,
        "decision_log_head": decided_entry["hash"],
    })


# ---------------------------------------------------------------------------
# ENC-FTR-121 Ph4 / ENC-TSK-J71 — escalation.watch cursor polling (§5.4, §5.9)
# ---------------------------------------------------------------------------


def _decode_watch_cursor(raw: str) -> Dict[str, int]:
    """Decode the opaque watch cursor: base64url(JSON {escalation_id: events_consumed}).

    Event timestamps are second-granular and FSM edges (applying→applied) land
    inside one second, so a timestamp cursor would drop same-second events.
    The cursor instead counts consumed events per escalation against the
    append-only events array — lossless and stable on empty polls. Garbage or
    absent cursors decode to {} (full replay; events are facts, replay is safe).
    """
    if not raw:
        return {}
    try:
        decoded = json.loads(base64.urlsafe_b64decode(raw.encode("ascii")).decode("utf-8"))
        if not isinstance(decoded, dict):
            return {}
        return {str(k): int(v) for k, v in decoded.items() if int(v) >= 0}
    except Exception:  # noqa: BLE001 — any malformed cursor means full replay
        return {}


def _encode_watch_cursor(counts: Dict[str, int]) -> str:
    return base64.urlsafe_b64encode(
        json.dumps(counts, sort_keys=True).encode("utf-8")
    ).decode("ascii")


def _handle_escalation_watch(event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    """GET /api/v1/coordination/escalations/watch — session-scoped event polling.

    Returns escalation lifecycle events newer than the supplied cursor across
    every escalation the calling session originated, and refreshes the
    session's last_activity_at heartbeat (§5.9) so a listening agent survives
    the idle sweep while waiting on io. Read-scoped: agent credentials are the
    intended callers (this is the agent side of the loop; approval stays
    Cognito-only). Recommended polling: 15-30s with exponential backoff after
    two idle hours (§5.8).
    """
    params = event.get("queryStringParameters") or {}
    session_id = str(params.get("session_id") or "").strip()
    if not session_id:
        return _error(400, "Query parameter 'session_id' is required (ENC-SES-*).")
    project_id = str(params.get("project_id") or "enceladus").strip()
    cursor_counts = _decode_watch_cursor(str(params.get("since") or "").strip())

    ddb = _get_ddb()
    query_kwargs: Dict[str, Any] = {
        "TableName": TRACKER_TABLE,
        "KeyConditionExpression": "project_id = :pid AND begins_with(record_id, :prefix)",
        "FilterExpression": "requested_by.session_id = :sid",
        "ExpressionAttributeValues": {
            ":pid": _serialize(project_id),
            ":prefix": _serialize("escalation#"),
            ":sid": _serialize(session_id),
        },
    }
    escalations = []
    try:
        while True:
            page = ddb.query(**query_kwargs)
            escalations.extend(_deserialize(raw) for raw in page.get("Items", []))
            last_key = page.get("LastEvaluatedKey")
            if not last_key:
                break
            query_kwargs["ExclusiveStartKey"] = last_key
    except Exception as exc:
        logger.error("escalation watch query failed: %s", exc)
        return _error(500, "Failed to read escalations for watch.")

    new_events = []
    next_counts = dict(cursor_counts)
    for escalation in escalations:
        escalation_id = str(escalation.get("item_id") or "")
        events = escalation.get("events") or []
        consumed = cursor_counts.get(escalation_id, 0)
        for entry in events[consumed:]:
            if not isinstance(entry, dict):
                continue
            emitted = {
                "escalation_id": escalation_id,
                "escalation_status": escalation.get("status"),
                "target_record_id": escalation.get("target_record_id"),
                "event_type": entry.get("event_type"),
                "at": entry.get("at"),
                "actor": entry.get("actor"),
            }
            if entry.get("detail") is not None:
                emitted["detail"] = entry.get("detail")
            if entry.get("guidance_note"):
                emitted["guidance_note"] = entry.get("guidance_note")
            new_events.append(emitted)
        next_counts[escalation_id] = len(events)

    new_events.sort(key=lambda item: (str(item.get("at") or ""), str(item["escalation_id"])))
    session_touched = False
    try:
        session_touched = _agent_id_alloc.touch_session_activity(session_id)
    except Exception as exc:  # noqa: BLE001 — heartbeat failure must not fail the poll
        logger.error("watch heartbeat touch failed for %s: %s", session_id, exc)

    return _response(200, {
        "success": True,
        "session_id": session_id,
        "project_id": project_id,
        "events": new_events,
        "count": len(new_events),
        "next_cursor": _encode_watch_cursor(next_counts),
        "session_touched": session_touched,
    })


def _handle_lesson_candidate_approve(
    document_id: str, event: Dict[str, Any], claims: Dict[str, Any]
) -> Dict[str, Any]:
    """POST /api/v1/coordination/lesson-candidates/{documentId}/approve

    ENC-TSK-J46 / ENC-FTR-096 Ph2. Promotes a pending lesson-candidate document
    (drafted by the I84 memory_consolidation Lambda) to a governed ENC-LSN
    record via the same creation surface as tracker.create_lesson, stamping the
    candidate document_id into evidence_chain for LEARNED_FROM provenance, then
    marks the candidate handoff_status='approved'. Cognito session required —
    no agent session may promote a lesson candidate autonomously.
    """
    if not _is_cognito_session(claims):
        return _error(
            403,
            "Approving a lesson candidate requires Cognito authentication (PWA session only).",
        )

    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _error(400, "Invalid JSON body")

    candidate = _invoke_document_api("GET", document_id)
    if candidate.get("_status_code") != 200:
        return _error(404, f"Lesson candidate '{document_id}' not found or unreadable.")
    if candidate.get("document_subtype") != "lesson-candidate":
        return _error(400, f"Document '{document_id}' is not a lesson-candidate.")
    if candidate.get("handoff_status") != "pending":
        return _error(
            409,
            f"Lesson candidate '{document_id}' is not pending (handoff_status="
            f"{candidate.get('handoff_status')!r}); it may already have been decided.",
        )

    title = str(body.get("title") or candidate.get("title") or "").strip()
    observation = str(body.get("observation") or "").strip()
    insight = str(body.get("insight") or "").strip()
    if not title:
        return _error(400, "title is required (candidate title was empty).")
    if not observation:
        return _error(400, "observation is required: what was observed in the candidate data.")
    if not insight:
        return _error(400, "insight is required: what was learned from the observation.")

    pillar_scores, pillar_err = _validate_lesson_pillar_scores(body.get("pillar_scores"))
    if pillar_err:
        return _error(400, pillar_err)

    provenance = str(body.get("provenance") or "human").strip()
    if provenance not in _LESSON_VALID_PROVENANCE:
        return _error(400, f"Invalid provenance '{provenance}'. Allowed: {list(_LESSON_VALID_PROVENANCE)}")

    evidence_chain = [document_id]
    extra_evidence = body.get("evidence_chain")
    if isinstance(extra_evidence, list):
        evidence_chain.extend(str(e).strip() for e in extra_evidence if str(e).strip())

    project_id = str(candidate.get("project_id") or GOVERNANCE_PROJECT_ID)
    try:
        meta = _load_project_meta(project_id)
    except (ValueError, RuntimeError) as exc:
        return _error(400, str(exc))

    try:
        lesson_id = _create_lesson_record(
            project_id,
            meta.prefix,
            title,
            observation,
            insight,
            evidence_chain,
            pillar_scores,
            provenance=provenance,
            category=body.get("category"),
            confidence=body.get("confidence"),
            description=body.get("description"),
        )
    except ClientError as exc:
        logger.exception("lesson_candidate_approve: lesson create failed")
        return _error(500, f"Failed to create lesson record: {exc}")

    approved_by = _resolve_decider_identity(claims)
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    try:
        _finalize_lesson_candidate_decision(
            document_id,
            "approved",
            approved_by,
            f"Promoted to {lesson_id} (ENC-TSK-J46 lesson-candidate curation).",
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            logger.warning(
                "lesson_candidate_approve: %s created but candidate %s was decided "
                "concurrently -- candidate handoff_status left unchanged.",
                lesson_id, document_id,
            )
        else:
            logger.exception(
                "lesson_candidate_approve: %s created but candidate patch failed", lesson_id
            )

    return _response(
        200,
        {
            "success": True,
            "document_id": document_id,
            "lesson_id": lesson_id,
            "handoff_status": "approved",
            "approved_by": approved_by,
            "approved_at": now,
        },
    )


def _handle_lesson_candidate_reject(
    document_id: str, event: Dict[str, Any], claims: Dict[str, Any]
) -> Dict[str, Any]:
    """POST /api/v1/coordination/lesson-candidates/{documentId}/reject

    ENC-TSK-J46 / ENC-FTR-096 Ph2. Marks a pending lesson-candidate document
    handoff_status='stale' and appends the rejection reason to its append-only
    decision_log (list_append; the document itself is never deleted or
    overwritten). Cognito session required.
    """
    if not _is_cognito_session(claims):
        return _error(
            403,
            "Rejecting a lesson candidate requires Cognito authentication (PWA session only).",
        )

    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _error(400, "Invalid JSON body")

    rejection_reason = str(body.get("rejection_reason") or "").strip()
    if len(rejection_reason) < 10:
        return _error(400, "rejection_reason is required and must be at least 10 characters")

    candidate = _invoke_document_api("GET", document_id)
    if candidate.get("_status_code") != 200:
        return _error(404, f"Lesson candidate '{document_id}' not found or unreadable.")
    if candidate.get("document_subtype") != "lesson-candidate":
        return _error(400, f"Document '{document_id}' is not a lesson-candidate.")
    if candidate.get("handoff_status") != "pending":
        return _error(
            409,
            f"Lesson candidate '{document_id}' is not pending (handoff_status="
            f"{candidate.get('handoff_status')!r}); it may already have been decided.",
        )

    rejected_by = _resolve_decider_identity(claims)
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    try:
        _finalize_lesson_candidate_decision(document_id, "stale", rejected_by, rejection_reason)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            return _error(
                409,
                f"Lesson candidate '{document_id}' was decided concurrently by another request.",
            )
        logger.exception("lesson_candidate_reject: candidate write failed")
        return _error(500, f"Failed to reject lesson candidate: {exc}")

    return _response(
        200,
        {
            "success": True,
            "document_id": document_id,
            "handoff_status": "stale",
            "rejected_by": rejected_by,
            "rejected_at": now,
            "rejection_reason": rejection_reason,
        },
    )


def _handle_components_cloudwatch_event(
    component_id: str, event: Dict[str, Any]
) -> Dict[str, Any]:
    """POST /api/v1/coordination/components/{id}/cloudwatch_event — v5 stub.

    ENC-TSK-F43 / DOC-546B896390EA §8. CloudWatch alarm automation is deferred
    to v5. Any non-empty JSON body is accepted; malformed bodies are treated
    gracefully. Always returns HTTP 501.
    """
    try:
        json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        pass  # treat malformed body as empty — still 501, no 500
    return _response(
        501,
        {
            "error": "CloudWatch automation not available until v5",
            "component_id": component_id,
        },
    )


# ============================================================================
# ENC-FTR-076 v2 / ENC-TSK-F40 — state machine + edge + advance/revert/deprecate/
# restore handlers. Spec: DOC-546B896390EA §3 (state machine), §4 (edge types),
# §9 (MCP surface). Governance dict source of truth: v2026-04-19.04
# entities.component_registry.component.fields.lifecycle_status.transition_table
# and component_registry.graph_edges.
# ============================================================================

# Lifecycle status sets (mirrors component_registry.opacity_model in the
# governance dictionary). Kept here so handlers can fail fast without loading
# the full dict slice for simple membership checks.
_COMPONENT_LIFECYCLE_OPAQUE_STATUSES = frozenset({"archived"})
_COMPONENT_LIFECYCLE_BLOCKED_STATUSES = frozenset({"proposed", "deprecated"})
_COMPONENT_LIFECYCLE_PERMITTED_STATUSES = frozenset(
    {"approved", "designed", "development", "production", "code-red"}
)
_COMPONENT_LIFECYCLE_ALL_STATUSES = (
    _COMPONENT_LIFECYCLE_OPAQUE_STATUSES
    | _COMPONENT_LIFECYCLE_BLOCKED_STATUSES
    | _COMPONENT_LIFECYCLE_PERMITTED_STATUSES
)

# Fallback transition table — used ONLY when governance dictionary load fails.
# Matches DOC-546B896390EA §3.2 verbatim. Governance dictionary is authoritative
# and read at cold start by _component_transition_table_cached().
_COMPONENT_FALLBACK_TRANSITION_TABLE = {
    "proposed": ["approved", "archived"],
    "approved": ["designed"],
    "designed": ["development", "approved"],
    "development": ["production", "designed"],
    "production": ["code-red", "deprecated", "development"],
    "code-red": ["production", "deprecated"],
    "deprecated": ["production"],
    "archived": [],
}

# Hard blocks per §3.2 — enforced INDEPENDENTLY of the transition table.
_COMPONENT_HARD_BLOCKED_TRANSITIONS = frozenset({
    ("deprecated", "development"),  # version-fork required (-v2/-v3 naming, DD-3)
    # archived->any enforced via source-status check (archived has empty
    # transition list; explicit guard below keeps the error envelope specific).
})

# Edge type spec (mirrors governance dict component_registry.graph_edges).
_COMPONENT_EDGE_TYPES = frozenset({"DESIGNS", "IMPLEMENTS", "DEPLOYS"})

_COMPONENT_EDGE_REL_NAMES = {
    "DESIGNS": ("designs", "designed-by"),
    "IMPLEMENTS": ("implements", "implemented-by"),
    "DEPLOYS": ("deploys", "deployed-by"),
}

_COMPONENT_EDGE_CARDINALITY = {
    "DESIGNS": "strict_1_to_1",
    "IMPLEMENTS": "strict_1_to_1",
    "DEPLOYS": "append_ok",
}

# Immutability trigger fields per edge type (spec DOC-546B896390EA §4.1–4.3).
_COMPONENT_EDGE_LOCK_FIELDS = {
    "DESIGNS": "closed_count",      # locks at closed_count >= 1
    "IMPLEMENTS": "checkout_count", # locks at checkout_count >= 1
    "DEPLOYS": None,                # per-edge lock on task deploy-success status
}

# Agent-permitted component.advance targets per §3.3. io authority is
# unconditional for permitted transitions; agent authority is conditional
# on the evidence gate passing. These are the ONLY targets agents may request.
_COMPONENT_AGENT_PERMITTED_TARGETS = frozenset(
    {"designed", "development", "production", "code-red"}
)


# Module-level cache of the transition table slice. Populated on first use.
# Refresh is not implemented here — a new Lambda cold start picks up
# governance dictionary updates, which matches the F53 dictionary rollout
# cadence (policy bumps arrive via deploy, not live config reloads).
_COMPONENT_TRANSITION_TABLE_CACHE: Optional[Dict[str, List[str]]] = None


def _component_transition_table_cached() -> Dict[str, List[str]]:
    """Return the authoritative transition table, cached for the lifetime of
    this container. Reads the governance dictionary slice at
    entities.component_registry.component.fields.lifecycle_status.transition_table.transitions.
    Falls back to the pinned _COMPONENT_FALLBACK_TRANSITION_TABLE if any lookup
    fails, keeping the handler fail-safe even when governance is temporarily
    unavailable.
    """
    global _COMPONENT_TRANSITION_TABLE_CACHE
    if _COMPONENT_TRANSITION_TABLE_CACHE is not None:
        return _COMPONENT_TRANSITION_TABLE_CACHE

    try:
        dictionary, _source = _load_governance_dictionary()
        entities = dictionary.get("entities", {}) if isinstance(dictionary, dict) else {}
        comp = entities.get("component_registry.component", {}) or {}
        fields = comp.get("fields", {}) or {}
        lifecycle = fields.get("lifecycle_status", {}) or {}
        tt = lifecycle.get("transition_table", {}) or {}
        transitions = tt.get("transitions")
        if isinstance(transitions, dict) and transitions:
            normalized: Dict[str, List[str]] = {}
            for src, targets in transitions.items():
                if isinstance(src, str) and isinstance(targets, list):
                    normalized[src] = [str(t) for t in targets if isinstance(t, str)]
            if normalized:
                _COMPONENT_TRANSITION_TABLE_CACHE = normalized
                return normalized
    except Exception as exc:  # pragma: no cover — defensive, any failure falls back
        logger.warning(
            "Unable to load transition_table from governance dictionary; "
            "using pinned fallback (%s)", exc,
        )

    _COMPONENT_TRANSITION_TABLE_CACHE = dict(_COMPONENT_FALLBACK_TRANSITION_TABLE)
    return _COMPONENT_TRANSITION_TABLE_CACHE


def _validate_lifecycle_transition(
    from_status: str, to_status: str
) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """Validate a component lifecycle transition (ENC-FTR-076 v2 AC[1a]).

    Returns (True, None) if the transition is permitted by the governance
    transition table and not blocked by a hard rule. Otherwise returns
    (False, error_envelope) where the envelope has
      code=LIFECYCLE_TRANSITION_UNMET
      details={from_status, to_status, allowed_targets, remediation_guidance}

    Hard blocks enforced INDEPENDENTLY of the table per DOC-546B896390EA §3.2:
      - deprecated->development (version-fork required, DD-3)
      - archived->any (terminal, no recovery path)
    """
    src = str(from_status or "").strip().lower()
    dst = str(to_status or "").strip().lower()

    # archived is terminal — independent hard block.
    if src == "archived":
        return False, {
            "code": "LIFECYCLE_TRANSITION_UNMET",
            "details": {
                "from_status": src,
                "to_status": dst,
                "allowed_targets": [],
                "reason": "archived_is_terminal",
                "remediation_guidance": (
                    "archived is a permanent terminal lifecycle status "
                    "(DOC-546B896390EA §3.2 hard block). No recovery path "
                    "exists; register a new component with a -v2/-v3 suffix "
                    "if new development is required."
                ),
            },
        }

    # deprecated->development is a hard block even if table ever includes it.
    if (src, dst) in _COMPONENT_HARD_BLOCKED_TRANSITIONS:
        return False, {
            "code": "LIFECYCLE_TRANSITION_UNMET",
            "details": {
                "from_status": src,
                "to_status": dst,
                "allowed_targets": list(_component_transition_table_cached().get(src, [])),
                "reason": "hard_block_deprecated_to_development",
                "remediation_guidance": (
                    "deprecated->development is a HARD BLOCK "
                    "(DOC-546B896390EA §3.2, DD-3). Register a new component "
                    "with the -v2/-v3 suffix convention; the deprecated "
                    "original never reactivates into development."
                ),
            },
        }

    table = _component_transition_table_cached()
    allowed = table.get(src, [])
    if dst in allowed:
        return True, None

    return False, {
        "code": "LIFECYCLE_TRANSITION_UNMET",
        "details": {
            "from_status": src,
            "to_status": dst,
            "allowed_targets": list(allowed),
            "reason": "transition_not_in_table",
            "remediation_guidance": (
                f"lifecycle_status='{src}' may transition only to "
                f"{sorted(allowed)} per the governance transition table "
                "(entities.component_registry.component.fields.lifecycle_status."
                "transition_table.transitions). See DOC-546B896390EA §3.2."
            ),
        },
    }


def _component_gate_error_envelope(
    code: str,
    *,
    message: str,
    component_id: str,
    from_status: str = "",
    to_status: str = "",
    details_extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Uniform self-correcting error envelope for component state machine
    violations (LIFECYCLE_TRANSITION_UNMET, GATE_CONDITION_UNMET,
    AUTHORITY_MATRIX_DENIED, EDGE_UNIQUENESS_VIOLATION, EDGE_LOCKED)."""
    details: Dict[str, Any] = {"component_id": component_id}
    if from_status:
        details["from_status"] = from_status
    if to_status:
        details["to_status"] = to_status
    if details_extra:
        details.update(details_extra)
    # _error serializes extras into the error envelope; preserve the shape
    # by passing details individually via kwargs.
    return _error(
        # Status code chosen by caller based on the violation type:
        # 400 for gate/transition, 403 for authority, 409 for uniqueness,
        # 423 for locked-edge mutation.
        details.pop("__status", 400),
        message,
        code=code,
        **details,
    )


def _get_component_record(component_id: str) -> Optional[Dict[str, Any]]:
    """Fetch a component record from DynamoDB, returning a plain dict or None."""
    ddb = _get_ddb()
    resp = ddb.get_item(
        TableName=COMPONENTS_TABLE,
        Key={"component_id": {"S": component_id}},
    )
    item = resp.get("Item")
    if not item:
        return None
    return _ddb_to_py(item)


def _get_task_record(task_id: str) -> Optional[Dict[str, Any]]:
    """Fetch a task record from DynamoDB tracker table by item_id.

    Returns the full record as a plain dict, or None if not found.
    Primary path: direct get_item using the known composite key (project_id=enceladus,
    record_id=task#<item_id>). Fallback: full-table scan for cross-project tasks.
    The previous scan(Limit=2) evaluated at most 2 items before filtering and was
    statistically unable to locate any specific task in a large table (ENC-ISS-300).
    """
    ddb = _get_ddb()
    normalized = task_id.strip()
    record_key = normalized if normalized.startswith("task#") else f"task#{normalized}"
    item_id = normalized if not normalized.startswith("task#") else normalized[len("task#"):]

    # Primary path: direct key lookup for the common single-project case.
    try:
        resp = ddb.get_item(
            TableName=TRACKER_TABLE,
            Key={"project_id": {"S": "enceladus"}, "record_id": {"S": record_key}},
        )
        item = resp.get("Item")
        if item:
            return _ddb_to_py(item)
    except Exception as exc:
        logger.warning("get_item for task %s failed, falling back to scan: %s", item_id, exc)

    # Fallback: full scan for cross-project tasks not keyed under 'enceladus'.
    try:
        resp = ddb.scan(
            TableName=TRACKER_TABLE,
            FilterExpression="item_id = :iid AND record_type = :rt",
            ExpressionAttributeValues={
                ":iid": {"S": item_id},
                ":rt": {"S": "task"},
            },
        )
    except Exception as exc:
        logger.warning("Unable to scan tracker for task %s: %s", item_id, exc)
        return None

    items = resp.get("Items", [])
    if not items:
        return None
    return _ddb_to_py(items[0])


def _query_component_edges(
    component_id: str, rel_type: str
) -> List[Dict[str, Any]]:
    """Return all forward edges of the given relationship type from a component.

    Tracker relationship rows are keyed as rel#{source_id}#{rel_type}#{target_id}.
    We scan for rows where source_id=component_id, relationship_type=rel_type,
    is_inverse=false (forward edges only).
    """
    ddb = _get_ddb()
    scan_kwargs: Dict[str, Any] = {
        "TableName": TRACKER_TABLE,
        "FilterExpression": (
            "source_id = :sid AND relationship_type = :rt "
            "AND record_type = :rec AND is_inverse = :false"
        ),
        "ExpressionAttributeValues": {
            ":sid": {"S": component_id},
            ":rt": {"S": rel_type},
            ":rec": {"S": "relationship"},
            ":false": {"BOOL": False},
        },
    }
    items: List[Dict[str, Any]] = []
    try:
        while True:
            resp = ddb.scan(**scan_kwargs)
            items.extend(resp.get("Items", []))
            last_key = resp.get("LastEvaluatedKey")
            if not last_key:
                break
            scan_kwargs["ExclusiveStartKey"] = last_key
    except Exception as exc:
        logger.warning(
            "Unable to scan for %s edges from %s: %s",
            rel_type, component_id, exc,
        )
        return []
    return [_ddb_to_py(i) for i in items]


def _query_task_inverse_edges(
    task_id: str, inverse_rel_type: str
) -> List[Dict[str, Any]]:
    """Return inverse edges pointing at a task (e.g. 'designed-by', 'implemented-by').

    Mirrors _query_component_edges but scans for source_id=task_id,
    relationship_type=inverse_rel_type, record_type=relationship, is_inverse=true.
    Used for 1:1 cardinality checks (task must not already be DESIGNED_BY
    another component).
    """
    ddb = _get_ddb()
    scan_kwargs: Dict[str, Any] = {
        "TableName": TRACKER_TABLE,
        "FilterExpression": (
            "source_id = :sid AND relationship_type = :rt "
            "AND record_type = :rec AND is_inverse = :true"
        ),
        "ExpressionAttributeValues": {
            ":sid": {"S": task_id},
            ":rt": {"S": inverse_rel_type},
            ":rec": {"S": "relationship"},
            ":true": {"BOOL": True},
        },
    }
    items: List[Dict[str, Any]] = []
    try:
        while True:
            resp = ddb.scan(**scan_kwargs)
            items.extend(resp.get("Items", []))
            last_key = resp.get("LastEvaluatedKey")
            if not last_key:
                break
            scan_kwargs["ExclusiveStartKey"] = last_key
    except Exception as exc:
        logger.warning(
            "Unable to scan for inverse %s edges on %s: %s",
            inverse_rel_type, task_id, exc,
        )
        return []
    return [_ddb_to_py(i) for i in items]


def _edge_is_locked(
    edge_type: str, task_record: Optional[Dict[str, Any]]
) -> Tuple[bool, Dict[str, Any]]:
    """Return (locked, details) for a typed edge based on the task it links to.

    DESIGNS locks when task.closed_count >= 1.
    IMPLEMENTS locks when task.checkout_count >= 1.
    DEPLOYS per-edge: locks when the linked task has reached deploy-success.
    """
    if not task_record:
        return False, {"reason": "task_not_found"}

    if edge_type == "DESIGNS":
        cc = int(task_record.get("closed_count") or 0)
        if cc >= 1:
            return True, {
                "lock_trigger": "closed_count_ge_1",
                "closed_count": cc,
            }
        return False, {"closed_count": cc}

    if edge_type == "IMPLEMENTS":
        co = int(task_record.get("checkout_count") or 0)
        if co >= 1:
            return True, {
                "lock_trigger": "checkout_count_ge_1",
                "checkout_count": co,
            }
        return False, {"checkout_count": co}

    if edge_type == "DEPLOYS":
        status = str(task_record.get("status") or "").strip().lower()
        if status == "deploy-success":
            return True, {
                "lock_trigger": "task_status_deploy_success",
                "task_status": status,
            }
        return False, {"task_status": status}

    return False, {"reason": "unknown_edge_type"}


def _handle_components_add_edge(
    component_id: str, event: Dict[str, Any], claims: Dict[str, Any]
) -> Dict[str, Any]:
    """POST /api/v1/coordination/components/{componentId}/add_edge — typed edge write.

    ENC-FTR-076 v2 / ENC-TSK-F40 / DOC-546B896390EA §4. Body:
      edge_type: "DESIGNS" | "IMPLEMENTS" | "DEPLOYS"
      task_id:   "ENC-TSK-..."

    Strict 1:1 for DESIGNS/IMPLEMENTS (refuses if either endpoint already has
    an edge of that type). Append-ok for DEPLOYS. Writes forward+inverse rows
    atomically via transact_write_items. Returns 409 EDGE_UNIQUENESS_VIOLATION
    on cardinality conflict, 423 EDGE_LOCKED on locked-edge mutation.
    """
    if not ENABLE_COMPONENT_PROPOSAL:
        return _error(
            503,
            "component.add_edge is not enabled (ENABLE_COMPONENT_PROPOSAL=false).",
        )

    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _component_validation_error(
            400, "Invalid JSON body", component_id=component_id, expected_type="object",
        )

    edge_type = str(body.get("edge_type") or "").strip().upper()
    task_id = str(body.get("task_id") or "").strip()

    if not edge_type:
        return _component_validation_error(
            400, "edge_type is required",
            field="edge_type", component_id=component_id,
            expected_type="enum", allowed_values=sorted(_COMPONENT_EDGE_TYPES),
        )
    if edge_type not in _COMPONENT_EDGE_TYPES:
        return _component_validation_error(
            400,
            f"Invalid edge_type '{edge_type}'. Allowed: {sorted(_COMPONENT_EDGE_TYPES)}",
            field="edge_type", component_id=component_id,
            expected_type="enum", allowed_values=sorted(_COMPONENT_EDGE_TYPES),
        )
    if not task_id:
        return _component_validation_error(
            400, "task_id is required",
            field="task_id", component_id=component_id, expected_type="string",
        )

    # Existence + lifecycle_status gate for the component.
    component = _get_component_record(component_id)
    if not component:
        return _error(404, f"Component '{component_id}' not found")
    current_status = str(component.get("lifecycle_status") or "").strip().lower()
    if current_status in _COMPONENT_LIFECYCLE_OPAQUE_STATUSES:
        # OPAQUE: indistinguishable from 404.
        return _error(404, f"Component '{component_id}' not found")
    if current_status not in _COMPONENT_LIFECYCLE_PERMITTED_STATUSES:
        return _error(
            400,
            (
                f"Component '{component_id}' lifecycle_status='{current_status}' "
                f"is not in PERMITTED_STATUSES={sorted(_COMPONENT_LIFECYCLE_PERMITTED_STATUSES)}. "
                "Edges may only be added to components in a permitted lifecycle state."
            ),
            code="EDGE_TARGET_BLOCKED",
            component_id=component_id,
            current_lifecycle_status=current_status,
        )

    # Existence probe for the task.
    task = _get_task_record(task_id)
    if not task:
        return _component_validation_error(
            404, f"Task '{task_id}' not found in tracker",
            field="task_id", component_id=component_id, expected_type="string",
        )

    rel_type, inverse_type = _COMPONENT_EDGE_REL_NAMES[edge_type]
    cardinality = _COMPONENT_EDGE_CARDINALITY[edge_type]

    # Cardinality check for strict_1_to_1 edges.
    if cardinality == "strict_1_to_1":
        existing_fwd = _query_component_edges(component_id, rel_type)
        if existing_fwd:
            existing_task_id = str(existing_fwd[0].get("target_id") or "")
            return _error(
                409,
                (
                    f"Component '{component_id}' already has a {edge_type} edge "
                    f"to task '{existing_task_id}'. "
                    f"{edge_type} enforces strict 1:1 cardinality per "
                    "DOC-546B896390EA §4."
                ),
                code="EDGE_UNIQUENESS_VIOLATION",
                edge_type=edge_type,
                component_id=component_id,
                existing_task_id=existing_task_id,
                attempted_task_id=task_id,
            )
        existing_inv = _query_task_inverse_edges(task_id, inverse_type)
        if existing_inv:
            existing_comp = str(existing_inv[0].get("target_id") or "")
            return _error(
                409,
                (
                    f"Task '{task_id}' already has a {inverse_type.upper()} edge "
                    f"from component '{existing_comp}'. "
                    f"{edge_type} enforces strict 1:1 cardinality per "
                    "DOC-546B896390EA §4."
                ),
                code="EDGE_UNIQUENESS_VIOLATION",
                edge_type=edge_type,
                component_id=component_id,
                existing_task_id=existing_comp,
                attempted_task_id=task_id,
            )

    project_id = str(component.get("project_id") or "").strip() or "enceladus"
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    forward_sk = f"rel#{component_id}#{rel_type}#{task_id}"
    inverse_sk = f"rel#{task_id}#{inverse_type}#{component_id}"

    def _rel_item(sk: str, rt: str, src: str, tgt: str, is_inv: bool, canon_sk: str) -> Dict[str, Any]:
        return {
            "project_id": {"S": project_id},
            "record_id": {"S": sk},
            "record_type": {"S": "relationship"},
            "relationship_type": {"S": rt},
            "source_id": {"S": src},
            "target_id": {"S": tgt},
            "weight": {"N": "1.0"},
            "confidence": {"N": "1.0"},
            "reason": {"S": f"component.add_edge {edge_type} for {component_id}"},
            "provenance": {"S": "component.add_edge"},
            "is_inverse": {"BOOL": is_inv},
            "canonical_edge_id": {"S": canon_sk},
            "edge_type": {"S": edge_type},
            "created_at": {"S": now},
            "updated_at": {"S": now},
            "write_kind": {"S": "governed"},  # ENC-TSK-S47-0B
        }

    forward = _rel_item(forward_sk, rel_type, component_id, task_id, False, forward_sk)
    inverse = _rel_item(inverse_sk, inverse_type, task_id, component_id, True, forward_sk)

    ddb = _get_ddb()
    try:
        from enceladus_shared.relationship_store import build_create_transact_puts

        ddb.transact_write_items(
            TransactItems=build_create_transact_puts(TRACKER_TABLE, forward, inverse)
        )
    except ddb.exceptions.TransactionCanceledException as exc:
        reasons = getattr(exc, "response", {}).get("CancellationReasons") or []
        if any((r or {}).get("Code") == "ConditionalCheckFailed" for r in reasons):
            return _error(
                409,
                (
                    f"Edge rows for {edge_type} ({component_id} <-> {task_id}) "
                    "already exist. This duplicates an existing edge."
                ),
                code="EDGE_UNIQUENESS_VIOLATION",
                edge_type=edge_type,
                component_id=component_id,
                attempted_task_id=task_id,
            )
        logger.exception("component.add_edge transaction failed")
        return _error(500, f"Failed to add edge: {exc}")
    except Exception as exc:
        logger.exception("component.add_edge failed")
        return _error(500, f"Failed to add edge: {exc}")

    return _response(
        201,
        {
            "success": True,
            "component_id": component_id,
            "task_id": task_id,
            "edge_type": edge_type,
            "forward_edge_id": forward_sk,
            "inverse_edge_id": inverse_sk,
            "cardinality": cardinality,
            "created_at": now,
        },
    )


def _handle_components_remove_edge(
    component_id: str, event: Dict[str, Any], claims: Dict[str, Any]
) -> Dict[str, Any]:
    """POST /api/v1/coordination/components/{componentId}/remove_edge — typed edge delete.

    ENC-FTR-076 v2 / ENC-TSK-F40. Body:
      edge_type: "DESIGNS" | "IMPLEMENTS" | "DEPLOYS"
      task_id:   "ENC-TSK-..."

    Returns 423 EDGE_LOCKED if the immutability trigger has fired
    (DESIGNS: closed_count>=1; IMPLEMENTS: checkout_count>=1; DEPLOYS: linked
    task reached deploy-success). Otherwise atomically deletes forward+inverse.
    """
    if not ENABLE_COMPONENT_PROPOSAL:
        return _error(
            503,
            "component.remove_edge is not enabled (ENABLE_COMPONENT_PROPOSAL=false).",
        )

    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _component_validation_error(
            400, "Invalid JSON body", component_id=component_id, expected_type="object",
        )

    edge_type = str(body.get("edge_type") or "").strip().upper()
    task_id = str(body.get("task_id") or "").strip()

    if edge_type not in _COMPONENT_EDGE_TYPES:
        return _component_validation_error(
            400,
            f"Invalid edge_type '{edge_type}'. Allowed: {sorted(_COMPONENT_EDGE_TYPES)}",
            field="edge_type", component_id=component_id,
            expected_type="enum", allowed_values=sorted(_COMPONENT_EDGE_TYPES),
        )
    if not task_id:
        return _component_validation_error(
            400, "task_id is required",
            field="task_id", component_id=component_id, expected_type="string",
        )

    task = _get_task_record(task_id)
    locked, lock_details = _edge_is_locked(edge_type, task)
    if locked:
        return _error(
            423,
            (
                f"Edge {edge_type} ({component_id} -> {task_id}) is locked and "
                f"cannot be removed (trigger: {lock_details.get('lock_trigger')}). "
                "Locked edges are permanent per DOC-546B896390EA §4."
            ),
            code="EDGE_LOCKED",
            edge_type=edge_type,
            component_id=component_id,
            task_id=task_id,
            **lock_details,
        )

    rel_type, inverse_type = _COMPONENT_EDGE_REL_NAMES[edge_type]
    project_id = str((task or {}).get("project_id") or "enceladus")
    # Component project_id is the source of truth if we have it.
    component = _get_component_record(component_id)
    if component and component.get("project_id"):
        project_id = str(component.get("project_id"))

    forward_sk = f"rel#{component_id}#{rel_type}#{task_id}"
    inverse_sk = f"rel#{task_id}#{inverse_type}#{component_id}"

    ddb = _get_ddb()
    try:
        from enceladus_shared.relationship_store import build_delete_transact_deletes

        ddb.transact_write_items(
            TransactItems=build_delete_transact_deletes(
                TRACKER_TABLE,
                project_id_attr={"S": project_id},
                forward_sk=forward_sk,
                inverse_sk=inverse_sk,
            )
        )
    except ddb.exceptions.TransactionCanceledException as exc:
        reasons = getattr(exc, "response", {}).get("CancellationReasons") or []
        if any((r or {}).get("Code") == "ConditionalCheckFailed" for r in reasons):
            return _error(
                404,
                f"Edge {edge_type} ({component_id} -> {task_id}) not found",
                code="EDGE_NOT_FOUND",
                edge_type=edge_type,
                component_id=component_id,
                task_id=task_id,
            )
        logger.exception("component.remove_edge transaction failed")
        return _error(500, f"Failed to remove edge: {exc}")
    except Exception as exc:
        logger.exception("component.remove_edge failed")
        return _error(500, f"Failed to remove edge: {exc}")

    return _response(
        200,
        {
            "success": True,
            "component_id": component_id,
            "task_id": task_id,
            "edge_type": edge_type,
            "removed": True,
        },
    )


def _handle_components_advance(
    component_id: str, event: Dict[str, Any], claims: Dict[str, Any]
) -> Dict[str, Any]:
    """POST /api/v1/coordination/components/{componentId}/advance — lifecycle_status advance.

    ENC-FTR-076 v2 / ENC-TSK-F40 / DOC-546B896390EA §3. Authority matrix:
      - Agents may advance to: designed, development, production, code-red
        (forward only, with gate evidence)
      - io may advance to any table-permitted target (no gate required)

    Evidence gates (agent path):
      approved -> designed:    DESIGNS edge task closed_count >= 1
      designed -> development: IMPLEMENTS edge task checkout_count >= 1
      development -> production: IMPLEMENTS edge task status == deploy-success
      production <-> code-red: no gate
    """
    if not ENABLE_COMPONENT_PROPOSAL:
        return _error(
            503,
            "component.advance is not enabled (ENABLE_COMPONENT_PROPOSAL=false).",
        )

    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _component_validation_error(
            400, "Invalid JSON body", component_id=component_id, expected_type="object",
        )

    target_status = str(body.get("target_status") or "").strip().lower()
    if not target_status:
        return _component_validation_error(
            400, "target_status is required",
            field="target_status", component_id=component_id,
            expected_type="enum", allowed_values=sorted(_COMPONENT_LIFECYCLE_ALL_STATUSES),
        )
    if target_status not in _COMPONENT_LIFECYCLE_ALL_STATUSES:
        return _component_validation_error(
            400,
            f"Invalid target_status '{target_status}'. Allowed: {sorted(_COMPONENT_LIFECYCLE_ALL_STATUSES)}",
            field="target_status", component_id=component_id,
            expected_type="enum", allowed_values=sorted(_COMPONENT_LIFECYCLE_ALL_STATUSES),
        )

    component = _get_component_record(component_id)
    if not component:
        return _error(404, f"Component '{component_id}' not found")
    current_status = str(component.get("lifecycle_status") or "").strip().lower()
    # Opaque status: indistinguishable from 404.
    if current_status in _COMPONENT_LIFECYCLE_OPAQUE_STATUSES:
        return _error(404, f"Component '{component_id}' not found")

    # Transition table + hard block validation.
    valid, err = _validate_lifecycle_transition(current_status, target_status)
    if not valid:
        envelope = err or {}
        details = envelope.get("details") or {}
        return _error(
            400,
            (
                f"Cannot advance component '{component_id}' from "
                f"lifecycle_status='{current_status}' to '{target_status}': "
                f"{details.get('reason', 'not_permitted')}."
            ),
            code=envelope.get("code", "LIFECYCLE_TRANSITION_UNMET"),
            component_id=component_id,
            **details,
        )

    # ENC-TSK-S82 / ENC-ISS-805: the io-unconditional branch needs a human allowlisted decider.
    is_io = _require_component_decider(claims) is None

    # Authority matrix — agents are restricted to a fixed target subset.
    if not is_io and target_status not in _COMPONENT_AGENT_PERMITTED_TARGETS:
        return _error(
            403,
            (
                f"Agents may not advance a component to '{target_status}'. "
                f"Agent-permitted targets: {sorted(_COMPONENT_AGENT_PERMITTED_TARGETS)}. "
                "This target requires io (Cognito) authentication."
            ),
            code="AUTHORITY_MATRIX_DENIED",
            component_id=component_id,
            from_status=current_status,
            to_status=target_status,
            caller_role="agent",
            required_role="io",
        )

    # Agent-path evidence gates (DOC-546B896390EA §3.4). io bypasses gates.
    if not is_io:
        gate_err = _evaluate_advance_gate(component_id, current_status, target_status)
        if gate_err is not None:
            return gate_err

    refused = _ownership_api.check_lifecycle(_HOST, component, target_status)  # ENC-TSK-U25-0F
    if refused:
        return refused

    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    # Per-target status stamp fields. We always update lifecycle_status + updated_at.
    update_parts = ["#ls = :target", "#ua = :now"]
    attr_names = {"#ls": "lifecycle_status", "#ua": "updated_at"}
    attr_vals = {
        ":target": {"S": target_status},
        ":now": {"S": now},
        ":current": {"S": current_status},
    }

    # Target-specific stamps for downstream audit/telemetry.
    if target_status == "designed":
        update_parts.append("designed_at = :now")
    elif target_status == "development":
        update_parts.append("development_at = :now")
    elif target_status == "production":
        update_parts.append("production_at = :now")
    elif target_status == "code-red":
        update_parts.append("code_red_at = :now")

    ddb = _get_ddb()
    try:
        resp = ddb.update_item(
            TableName=COMPONENTS_TABLE,
            Key={"component_id": {"S": component_id}},
            UpdateExpression="SET " + ", ".join(update_parts),
            # Concurrency guard: re-check current status to prevent races.
            ConditionExpression=(
                "attribute_exists(component_id) AND #ls = :current"
            ),
            ExpressionAttributeNames=attr_names,
            ExpressionAttributeValues=attr_vals,
            ReturnValues="ALL_NEW",
        )
    except ddb.exceptions.ConditionalCheckFailedException:
        existing = ddb.get_item(
            TableName=COMPONENTS_TABLE,
            Key={"component_id": {"S": component_id}},
        ).get("Item")
        if not existing:
            return _error(404, f"Component '{component_id}' not found")
        fresh = _ddb_to_py(existing).get("lifecycle_status") or "production"
        return _error(
            409,
            (
                f"Component '{component_id}' lifecycle_status changed concurrently "
                f"(was '{current_status}', now '{fresh}'). Retry with the fresh value."
            ),
            code="LIFECYCLE_STATUS_CONCURRENT_MODIFICATION",
            component_id=component_id,
            observed_status=current_status,
            current_lifecycle_status=fresh,
        )
    except Exception as exc:
        logger.exception("component.advance failed")
        return _error(500, f"Failed to advance component: {exc}")

    updated = _ddb_to_py(resp.get("Attributes", {}))
    return _response(
        200,
        {
            "success": True,
            "component_id": component_id,
            "lifecycle_status": target_status,
            "previous_lifecycle_status": current_status,
            "advanced_at": now,
            "advanced_by": "io" if is_io else "agent",
            "component": updated,
        },
    )


def _evaluate_advance_gate(
    component_id: str, from_status: str, to_status: str
) -> Optional[Dict[str, Any]]:
    """Evaluate the evidence gate for an agent-initiated component.advance.

    Returns None if the gate passes (or no gate applies), else a full API
    response (HTTP 400 GATE_CONDITION_UNMET) ready to return.

    Gates per DOC-546B896390EA §3.4:
      approved -> designed: DESIGNS edge task closed_count >= 1
      designed -> development: IMPLEMENTS edge task checkout_count >= 1
      development -> production: IMPLEMENTS edge task status == deploy-success
      production <-> code-red: no gate
    Other transitions: no agent gate (either io-only or not permitted).
    """
    pair = (from_status, to_status)

    # Transitions with no gate (agent-permitted or not-applicable).
    if pair in {("production", "code-red"), ("code-red", "production")}:
        return None

    if pair == ("approved", "designed"):
        return _evaluate_edge_gate(
            component_id,
            edge_type="DESIGNS",
            required_counter_field="closed_count",
            required_minimum=1,
            from_status=from_status,
            to_status=to_status,
            gate_spec="DOC-546B896390EA §3.4 approved->designed",
        )

    if pair == ("designed", "development"):
        return _evaluate_edge_gate(
            component_id,
            edge_type="IMPLEMENTS",
            required_counter_field="checkout_count",
            required_minimum=1,
            from_status=from_status,
            to_status=to_status,
            gate_spec="DOC-546B896390EA §3.4 designed->development",
        )

    if pair == ("development", "production"):
        return _evaluate_edge_gate(
            component_id,
            edge_type="IMPLEMENTS",
            required_status="deploy-success",
            from_status=from_status,
            to_status=to_status,
            gate_spec="DOC-546B896390EA §3.4 development->production",
        )

    # No gate defined for this transition along the agent path — but the
    # transition may still be table-permitted (e.g., development->designed
    # is a regression that is currently io-only). The authority-matrix check
    # in the caller has already filtered agent-impermissible targets, so
    # reaching this branch means the target is in
    # _COMPONENT_AGENT_PERMITTED_TARGETS but the (from, to) pair has no
    # explicit agent gate — fall through as "no gate required".
    return None


def _evaluate_edge_gate(
    component_id: str,
    *,
    edge_type: str,
    from_status: str,
    to_status: str,
    gate_spec: str,
    required_counter_field: str = "",
    required_minimum: int = 0,
    required_status: str = "",
) -> Optional[Dict[str, Any]]:
    """Helper: look up the DESIGNS/IMPLEMENTS edge from the component, fetch
    the linked task, and check either a counter (closed_count/checkout_count)
    or a status (deploy-success). Returns None on pass, else an HTTP 400
    GATE_CONDITION_UNMET response."""
    rel_type, _inv = _COMPONENT_EDGE_REL_NAMES[edge_type]
    edges = _query_component_edges(component_id, rel_type)
    if not edges:
        return _error(
            400,
            (
                f"Component '{component_id}' cannot advance {from_status}->{to_status}: "
                f"no {edge_type} edge registered. Create the edge first via "
                f"component.add_edge(edge_type='{edge_type}', task_id=...)."
            ),
            code="GATE_CONDITION_UNMET",
            component_id=component_id,
            from_status=from_status,
            to_status=to_status,
            required_edge=edge_type,
            missing_edge=True,
            gate_spec=gate_spec,
        )

    # strict_1_to_1 → pick first (and only) edge. Defensive in case the
    # cardinality invariant was ever violated elsewhere.
    task_id = str(edges[0].get("target_id") or "")
    task = _get_task_record(task_id)
    if not task:
        return _error(
            400,
            (
                f"Component '{component_id}' {edge_type} edge points at task "
                f"'{task_id}' which was not found in tracker. Unable to "
                "evaluate gate."
            ),
            code="GATE_CONDITION_UNMET",
            component_id=component_id,
            from_status=from_status,
            to_status=to_status,
            required_edge=edge_type,
            edge_task_id=task_id,
            task_not_found=True,
            gate_spec=gate_spec,
        )

    if required_counter_field:
        value = int(task.get(required_counter_field) or 0)
        if value < required_minimum:
            return _error(
                400,
                (
                    f"Component '{component_id}' cannot advance "
                    f"{from_status}->{to_status}: {edge_type} task "
                    f"'{task_id}' has {required_counter_field}={value} "
                    f"(required >= {required_minimum})."
                ),
                code="GATE_CONDITION_UNMET",
                component_id=component_id,
                from_status=from_status,
                to_status=to_status,
                required_edge=edge_type,
                edge_task_id=task_id,
                required_counter_field=required_counter_field,
                required_minimum=required_minimum,
                observed_value=value,
                gate_spec=gate_spec,
            )

    if required_status:
        observed = str(task.get("status") or "").strip().lower()
        if observed != required_status:
            return _error(
                400,
                (
                    f"Component '{component_id}' cannot advance "
                    f"{from_status}->{to_status}: {edge_type} task "
                    f"'{task_id}' status='{observed}' (required '{required_status}')."
                ),
                code="GATE_CONDITION_UNMET",
                component_id=component_id,
                from_status=from_status,
                to_status=to_status,
                required_edge=edge_type,
                edge_task_id=task_id,
                required_task_status=required_status,
                observed_task_status=observed,
                gate_spec=gate_spec,
            )

    return None


def _handle_components_deprecate(
    component_id: str, event: Dict[str, Any], claims: Dict[str, Any]
) -> Dict[str, Any]:
    """POST /api/v1/coordination/components/{componentId}/deprecate — io-only.

    ENC-FTR-076 v2 / ENC-TSK-F40 AC[1f]. Source status must be one of
    {production, development, code-red}. Writes lifecycle_status=deprecated
    + deprecated_at. Cognito-only (403 on internal-key callers).
    """
    if not ENABLE_COMPONENT_PROPOSAL:
        return _error(
            503,
            "component.deprecate is not enabled (ENABLE_COMPONENT_PROPOSAL=false).",
        )
    denied = _require_component_decider(claims)
    if denied:
        return denied

    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _component_validation_error(
            400, "Invalid JSON body", component_id=component_id, expected_type="object",
        )

    reason = (body.get("reason") or "").strip()

    component = _get_component_record(component_id)
    if not component:
        return _error(404, f"Component '{component_id}' not found")
    current = str(component.get("lifecycle_status") or "").strip().lower()
    if current in _COMPONENT_LIFECYCLE_OPAQUE_STATUSES:
        return _error(404, f"Component '{component_id}' not found")

    allowed_sources = {"production", "development", "code-red"}
    if current not in allowed_sources:
        return _error(
            409,
            (
                f"Component '{component_id}' cannot be deprecated from "
                f"lifecycle_status='{current}'. Allowed sources: "
                f"{sorted(allowed_sources)} per DOC-546B896390EA §3.3."
            ),
            code="LIFECYCLE_TRANSITION_UNMET",
            component_id=component_id,
            from_status=current,
            to_status="deprecated",
            allowed_source_statuses=sorted(allowed_sources),
        )

    refused = _ownership_api.check_lifecycle(_HOST, component, "deprecated")  # ENC-TSK-U25-0F
    if refused:
        return refused

    deciding = _resolve_decider_identity(claims)
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    update_parts = [
        "#ls = :deprecated",
        "#ua = :now",
        "deprecated_at = :now",
        "deprecated_by = :by",
    ]
    attr_vals = {
        ":deprecated": {"S": "deprecated"},
        ":current": {"S": current},
        ":now": {"S": now},
        ":by": {"S": deciding},
    }
    if reason:
        update_parts.append("deprecated_reason = :reason")
        attr_vals[":reason"] = {"S": reason}

    ddb = _get_ddb()
    try:
        resp = ddb.update_item(
            TableName=COMPONENTS_TABLE,
            Key={"component_id": {"S": component_id}},
            UpdateExpression="SET " + ", ".join(update_parts),
            ConditionExpression="attribute_exists(component_id) AND #ls = :current",
            ExpressionAttributeNames={"#ls": "lifecycle_status", "#ua": "updated_at"},
            ExpressionAttributeValues=attr_vals,
            ReturnValues="ALL_NEW",
        )
    except ddb.exceptions.ConditionalCheckFailedException:
        existing = ddb.get_item(
            TableName=COMPONENTS_TABLE,
            Key={"component_id": {"S": component_id}},
        ).get("Item")
        if not existing:
            return _error(404, f"Component '{component_id}' not found")
        fresh = _ddb_to_py(existing).get("lifecycle_status") or "production"
        return _error(
            409,
            (
                f"Component '{component_id}' lifecycle_status changed "
                f"concurrently (was '{current}', now '{fresh}')."
            ),
            code="LIFECYCLE_STATUS_CONCURRENT_MODIFICATION",
            component_id=component_id,
        )
    except Exception as exc:
        logger.exception("component.deprecate failed")
        return _error(500, f"Failed to deprecate component: {exc}")

    _publish_component_lifecycle_event(
        "component.deprecated",
        {
            "event_type": "component.deprecated",
            "component_id": component_id,
            "deprecated_at": now,
        },
    )
    return _response(
        200,
        {
            "success": True,
            "component_id": component_id,
            "lifecycle_status": "deprecated",
            "previous_lifecycle_status": current,
            "deprecated_at": now,
            "deprecated_by": deciding,
            "component": _ddb_to_py(resp.get("Attributes", {})),
        },
    )


def _handle_components_restore(
    component_id: str, event: Dict[str, Any], claims: Dict[str, Any]
) -> Dict[str, Any]:
    """POST /api/v1/coordination/components/{componentId}/restore — io-only.

    ENC-FTR-076 v2 / ENC-TSK-F40 AC[1f]. Source must be lifecycle_status=deprecated.
    Target is always production per §3.3. Writes lifecycle_status=production +
    restored_at. Cognito-only.
    """
    if not ENABLE_COMPONENT_PROPOSAL:
        return _error(
            503,
            "component.restore is not enabled (ENABLE_COMPONENT_PROPOSAL=false).",
        )
    denied = _require_component_decider(claims)
    if denied:
        return denied

    component = _get_component_record(component_id)
    if not component:
        return _error(404, f"Component '{component_id}' not found")
    current = str(component.get("lifecycle_status") or "").strip().lower()
    if current in _COMPONENT_LIFECYCLE_OPAQUE_STATUSES:
        return _error(404, f"Component '{component_id}' not found")
    if current != "deprecated":
        return _error(
            409,
            (
                f"Component '{component_id}' cannot be restored from "
                f"lifecycle_status='{current}'. Only 'deprecated' may be "
                "restored (target: production). See DOC-546B896390EA §3.3."
            ),
            code="LIFECYCLE_TRANSITION_UNMET",
            component_id=component_id,
            from_status=current,
            to_status="production",
            allowed_source_statuses=["deprecated"],
        )

    refused = _ownership_api.check_lifecycle(_HOST, component, "production")  # ENC-TSK-U25-0F
    if refused:
        return refused

    deciding = _resolve_decider_identity(claims)
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    ddb = _get_ddb()
    try:
        resp = ddb.update_item(
            TableName=COMPONENTS_TABLE,
            Key={"component_id": {"S": component_id}},
            UpdateExpression=(
                "SET #ls = :production, #ua = :now, "
                "restored_at = :now, restored_by = :by"
            ),
            ConditionExpression=(
                "attribute_exists(component_id) AND #ls = :deprecated"
            ),
            ExpressionAttributeNames={"#ls": "lifecycle_status", "#ua": "updated_at"},
            ExpressionAttributeValues={
                ":production": {"S": "production"},
                ":deprecated": {"S": "deprecated"},
                ":now": {"S": now},
                ":by": {"S": deciding},
            },
            ReturnValues="ALL_NEW",
        )
    except ddb.exceptions.ConditionalCheckFailedException:
        existing = ddb.get_item(
            TableName=COMPONENTS_TABLE,
            Key={"component_id": {"S": component_id}},
        ).get("Item")
        if not existing:
            return _error(404, f"Component '{component_id}' not found")
        fresh = _ddb_to_py(existing).get("lifecycle_status") or ""
        return _error(
            409,
            (
                f"Component '{component_id}' lifecycle_status changed "
                f"concurrently (was 'deprecated', now '{fresh}')."
            ),
            code="LIFECYCLE_STATUS_CONCURRENT_MODIFICATION",
            component_id=component_id,
        )
    except Exception as exc:
        logger.exception("component.restore failed")
        return _error(500, f"Failed to restore component: {exc}")

    _publish_component_lifecycle_event(
        "component.restored",
        {
            "event_type": "component.restored",
            "component_id": component_id,
            "restored_at": now,
        },
    )
    return _response(
        200,
        {
            "success": True,
            "component_id": component_id,
            "lifecycle_status": "production",
            "previous_lifecycle_status": "deprecated",
            "restored_at": now,
            "restored_by": deciding,
            "component": _ddb_to_py(resp.get("Attributes", {})),
        },
    )


def _handle_components_revert(
    component_id: str, event: Dict[str, Any], claims: Dict[str, Any]
) -> Dict[str, Any]:
    """POST /api/v1/coordination/components/{componentId}/revert — io-only atomic archive.

    ENC-FTR-076 v2 / ENC-TSK-F40 AC[1f]. Requires `reverted_reason` (min 10
    chars). Atomically writes lifecycle_status=archived, reverted_at,
    reverted_reason, archived_at in a single update. reverted is NEVER a
    stable lifecycle_status (DD-2). Cognito-only.
    """
    if not ENABLE_COMPONENT_PROPOSAL:
        return _error(
            503,
            "component.revert is not enabled (ENABLE_COMPONENT_PROPOSAL=false).",
        )
    denied = _require_component_decider(claims)
    if denied:
        return denied

    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _component_validation_error(
            400, "Invalid JSON body", component_id=component_id, expected_type="object",
        )

    reverted_reason = (body.get("reverted_reason") or "").strip()
    if len(reverted_reason) < 10:
        return _component_validation_error(
            400,
            "reverted_reason is required and must be at least 10 characters",
            field="reverted_reason", component_id=component_id, expected_type="string",
        )

    component = _get_component_record(component_id)
    if not component:
        return _error(404, f"Component '{component_id}' not found")
    current = str(component.get("lifecycle_status") or "").strip().lower()
    if current in _COMPONENT_LIFECYCLE_OPAQUE_STATUSES:
        # Already archived — 404 opacity contract.
        return _error(404, f"Component '{component_id}' not found")

    deciding = _resolve_decider_identity(claims)
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    ddb = _get_ddb()
    revert_kwargs = {
        "TableName": COMPONENTS_TABLE,
        "Key": {"component_id": {"S": component_id}},
        "UpdateExpression": (
            "SET #ls = :archived, #ua = :now, archived_at = :now, "
            "reverted_at = :now, reverted_reason = :reason, reverted_by = :by"
        ),
        "ConditionExpression": "attribute_exists(component_id) AND #ls <> :archived",
        "ExpressionAttributeNames": {"#ls": "lifecycle_status", "#ua": "updated_at"},
        "ExpressionAttributeValues": {
            ":archived": {"S": "archived"},
            ":now": {"S": now},
            ":reason": {"S": reverted_reason},
            ":by": {"S": deciding},
        },
        "ReturnValues": "ALL_NEW",
    }
    try:
        # ENC-TSK-U25-0F: archiving releases the component's claims in the same transaction.
        revert_kwargs, written = _ownership_api.release_component(
            _HOST, component_id, "Update", revert_kwargs, now
        )
        if written:
            resp = {"Attributes": _py_to_ddb(_get_component_record(component_id) or {})}
        else:
            resp = ddb.update_item(**revert_kwargs)
    except _ownership_api.Refused as refused:
        return refused.response(_HOST)
    except ddb.exceptions.ConditionalCheckFailedException:
        existing = ddb.get_item(
            TableName=COMPONENTS_TABLE,
            Key={"component_id": {"S": component_id}},
        ).get("Item")
        if not existing:
            return _error(404, f"Component '{component_id}' not found")
        if str(_ddb_to_py(existing).get("lifecycle_status") or "").strip().lower() not in _COMPONENT_LIFECYCLE_OPAQUE_STATUSES:
            return _component_changed(component_id)
        # Already archived — 404 per opacity contract.
        return _error(404, f"Component '{component_id}' not found")
    except Exception as exc:
        logger.exception("component.revert failed")
        return _error(500, f"Failed to revert component: {exc}")

    _publish_component_lifecycle_event(
        "component.reverted",
        {
            "event_type": "component.reverted",
            "component_id": component_id,
            "reverted_reason": reverted_reason,
            "reverted_at": now,
            "archived_at": now,
        },
    )
    return _response(
        200,
        {
            "success": True,
            "component_id": component_id,
            "lifecycle_status": "archived",
            "previous_lifecycle_status": current,
            "reverted_at": now,
            "reverted_reason": reverted_reason,
            "reverted_by": deciding,
            "archived_at": now,
            "component": _ddb_to_py(resp.get("Attributes", {})),
        },
    )


# ============================================================================
# End ENC-TSK-F40 state machine + edge + lifecycle handlers.
# ============================================================================


def _handle_components_update(
    component_id: str, event: Dict[str, Any], claims: Dict[str, Any]
) -> Dict[str, Any]:
    """PATCH /api/v1/coordination/components/{id} — update component fields.

    Updating transition_type requires Cognito session OR checkout-service-assistant key.
    """
    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _component_validation_error(400, "Invalid JSON body", component_id=component_id, expected_type="object")

    if not body:
        return _component_validation_error(400, "No fields to update", component_id=component_id)

    # ENC-TSK-S82 / ENC-ISS-805: governed fields are io-only (human allowlisted
    # decider). The checkout-service-assistant key keeps its server-to-server
    # allowance for the two transition-type fields only.
    # ENC-TSK-U25-0H / ENC-ISS-979: identity and ownership fields are governed
    # too -- they decide which files a component owns.
    _decider_denied = None
    _gov_fields = {
        "lifecycle_status", "status", "project_id", "component_id",
        "ownership_claims", "component_repo_dir", "component_class",
        "component_address_class", "component_address", "github_repo",
        # ENC-TSK-U76: an agent that could empty the list could remove its own gate
        "required_checks",
    }
    if _gov_fields & set(body.keys()):
        _decider_denied = _require_component_decider(claims)
    elif not (_is_assistant_request(event) and set(body.keys()) & {"transition_type", "required_transition_type"}):
        if {"transition_type", "required_transition_type"} & set(body.keys()):
            _decider_denied = _require_component_decider(claims)
    if _decider_denied:
        return _decider_denied

    # Auth guard: transition_type changes require Cognito or assistant key
    if "transition_type" in body:
        if not (_is_cognito_session(claims) or _is_assistant_request(event)):
            return _component_validation_error(
                403,
                (
                    "Updating transition_type requires Cognito authentication (PWA session) "
                    "or checkout-service-assistant key (ENC-FTR-041). "
                    "Direct agent writes via internal API key are not permitted."
                ),
                field="transition_type",
                component_id=component_id,
                expected_type="enum",
                allowed_values=sorted(_COMPONENT_TRANSITION_TYPES),
            )
        new_type = (body["transition_type"] or "").strip().lower()
        if new_type not in _COMPONENT_TRANSITION_TYPES:
            return _component_validation_error(
                400,
                f"Invalid transition_type '{new_type}'. Allowed: {sorted(_COMPONENT_TRANSITION_TYPES)}",
                field="transition_type",
                component_id=component_id,
                expected_type="enum",
                allowed_values=sorted(_COMPONENT_TRANSITION_TYPES),
            )

    # ENC-TSK-L77 / DOC-157A790F9E8B:
    # required_transition_type can be updated to any valid enum value but
    # NEVER unset back to null/empty/absent. Once populated, the field
    # remains a first-class governance invariant that checkout_service reads
    # for strictness enforcement. Cognito/assistant auth parallels the
    # transition_type guard.
    if "required_transition_type" in body:
        raw_required = body.get("required_transition_type")
        # Reject None, empty string, whitespace-only string.
        if raw_required is None or (
            isinstance(raw_required, str) and not raw_required.strip()
        ):
            return _component_validation_error(
                400,
                (
                    "required_transition_type cannot be unset to null/empty "
                    "(ENC-TSK-F50 / ENC-ISS-270). Once populated, the field "
                    "may be updated to a different valid enum value but never "
                    "cleared. Delete the component record if removal is the "
                    "actual intent."
                ),
                field="required_transition_type",
                component_id=component_id,
                expected_type="enum",
                allowed_values=sorted(_COMPONENT_TRANSITION_TYPES),
            )
        if not (_is_cognito_session(claims) or _is_assistant_request(event)):
            return _component_validation_error(
                403,
                (
                    "Updating required_transition_type requires Cognito "
                    "authentication (PWA session) or checkout-service-assistant "
                    "key. Direct agent writes via internal API key are not permitted."
                ),
                field="required_transition_type",
                component_id=component_id,
                expected_type="enum",
                allowed_values=sorted(_COMPONENT_TRANSITION_TYPES),
            )
        new_required = str(raw_required).strip().lower()
        if new_required not in _COMPONENT_TRANSITION_TYPES:
            return _component_validation_error(
                400,
                (
                    f"Invalid required_transition_type '{new_required}'. "
                    f"Allowed: {sorted(_COMPONENT_TRANSITION_TYPES)}"
                ),
                field="required_transition_type",
                component_id=component_id,
                expected_type="enum",
                allowed_values=sorted(_COMPONENT_TRANSITION_TYPES),
            )
        # Normalize the body value so the downstream update_parts loop writes
        # the clean enum, not whatever case/whitespace the caller sent.
        body["required_transition_type"] = new_required

    hardening_patch_fields = {
        "component_address",
        "component_repo_dir",
        "component_address_class",
        "component_class",
    }
    if hardening_patch_fields & set(body.keys()):
        if not (_is_cognito_session(claims) or _is_assistant_request(event)):
            return _component_validation_error(
                403,
                (
                    "Updating component identity fields requires Cognito "
                    "authentication (PWA session) or checkout-service-assistant key."
                ),
                field="component_address",
                component_id=component_id,
                expected_type="governed identity field",
            )
        # ENC-TSK-U25-0F: the directory comparison depends on the claims the row ends with.
        stored_claims = (
            body["ownership_claims"] if "ownership_claims" in body
            else (_get_component_record(component_id) or {}).get("ownership_claims")
        )
        hardening_error, hardening_fields = _validate_component_hardening_fields(
            body,
            component_id,
            require_all=False,
            has_claims=bool(stored_claims),
        )
        if hardening_error:
            return hardening_error
        body.update(hardening_fields)

    # Build update expression
    updatable_fields = {
        "component_name", "project_id", "category", "transition_type",
        # F50/AC-7: include required_transition_type so validated PATCHes persist.
        "required_transition_type",
        "component_address", "component_repo_dir", "component_address_class",
        "component_class", "required_transition_type_rationale",
        "description", "github_repo", "status", "assistant_reason",
    }
    # source_paths is a nested map — serialized via TypeSerializer, not as plain string
    updatable_map_fields = {"source_paths"}
    # ENC-TSK-E68 (ENC-PLN-031 Phase 3): capability-declaration list fields.
    updatable_list_fields = set(_COMPONENT_CAPABILITY_FIELDS)
    update_parts = []
    attr_names: Dict[str, str] = {}
    attr_vals: Dict[str, Any] = {}

    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    update_parts.append("#ua = :ua")
    attr_names["#ua"] = "updated_at"
    attr_vals[":ua"] = {"S": now}

    ss = TypeSerializer()
    if "ownership_claims" in body:  # ENC-TSK-U25-0F: canonical form is set by the ownership write
        if not isinstance(body["ownership_claims"], list):
            return _component_validation_error(
                400, "ownership_claims must be a list of claim strings",
                field="ownership_claims", component_id=component_id, expected_type="array[string]",
            )
    if "required_checks" in body:  # ENC-TSK-U76 (decider only, above)
        try:
            checks = _ownership_api.required_checks(_HOST, body["required_checks"])
        except _ownership_api.Refused as refused:
            return refused.response(_HOST)
        attr_names["#f_required_checks"] = "required_checks"
        attr_vals[":v_required_checks"] = ss.serialize(checks)
        update_parts.append("#f_required_checks = :v_required_checks")
    for field in updatable_map_fields:
        if field not in body:
            continue
        val = body[field]
        if not isinstance(val, dict):
            return _component_validation_error(
                400,
                f"{field} must be a JSON object",
                field=field,
                component_id=component_id,
                expected_type="object",
            )
        safe_name = f"#f_{field}"
        safe_val = f":v_{field}"
        attr_names[safe_name] = field
        attr_vals[safe_val] = ss.serialize(val)
        update_parts.append(f"{safe_name} = {safe_val}")

    for field in updatable_list_fields:
        if field not in body:
            continue
        val = body[field]
        if not isinstance(val, list) or any(not isinstance(v, str) for v in val):
            return _component_validation_error(
                400,
                f"{field} must be a list of strings",
                field=field,
                component_id=component_id,
                expected_type="array[string]",
            )
        safe_name = f"#f_{field}"
        safe_val = f":v_{field}"
        attr_names[safe_name] = field
        attr_vals[safe_val] = ss.serialize(val)
        update_parts.append(f"{safe_name} = {safe_val}")

    for field in updatable_fields:
        if field not in body:
            continue
        val = body[field]
        if field == "category" and val not in _COMPONENT_CATEGORIES:
            return _component_validation_error(
                400,
                f"Invalid category '{val}'. Allowed: {sorted(_COMPONENT_CATEGORIES)}",
                field=field,
                component_id=component_id,
                expected_type="enum",
                allowed_values=sorted(_COMPONENT_CATEGORIES),
            )
        if field == "status" and val not in _COMPONENT_STATUSES:
            return _component_validation_error(
                400,
                f"Invalid status '{val}'. Allowed: {sorted(_COMPONENT_STATUSES)}",
                field=field,
                component_id=component_id,
                expected_type="enum",
                allowed_values=sorted(_COMPONENT_STATUSES),
            )
        safe_name = f"#f_{field}"
        safe_val = f":v_{field}"
        attr_names[safe_name] = field
        attr_vals[safe_val] = {"S": str(val)} if isinstance(val, str) else {"S": str(val)}
        update_parts.append(f"{safe_name} = {safe_val}")

    if not update_parts:
        return _component_validation_error(
            400,
            "No valid fields to update",
            component_id=component_id,
        )

    update_expr = "SET " + ", ".join(update_parts)

    ddb = _get_ddb()
    update_kwargs = {
        "TableName": COMPONENTS_TABLE,
        "Key": {"component_id": {"S": component_id}},
        "UpdateExpression": update_expr,
        "ExpressionAttributeNames": attr_names,
        "ExpressionAttributeValues": attr_vals,
        "ConditionExpression": "attribute_exists(component_id)",
        "ReturnValues": "ALL_NEW",
    }
    warnings: list = []
    written = False
    # What this PATCH writes, among the fields the ownership rules judge (ENC-TSK-U25-0F).
    patch = {
        field: body[field] for field in body
        if field in _ownership_api.JUDGED_PATCH_FIELDS
        and (field in updatable_fields or field == "ownership_claims")
    }
    try:
        if patch:
            update_kwargs, warnings, written = _ownership_api.update_component(
                _HOST, component_id, patch, update_kwargs,
                _resolve_decider_identity(claims), now,
            )
        if written:
            resp = {"Attributes": _py_to_ddb(_get_component_record(component_id) or {})}
        else:
            resp = ddb.update_item(**update_kwargs)
        updated = _component_record_with_v3_compat(_ddb_to_py(resp.get("Attributes", {})))
        return _response(200, {"success": True, "component": updated, **({"warnings": warnings} if warnings else {})})
    except _ownership_api.Refused as refused:
        return refused.response(_HOST)
    except ddb.exceptions.ConditionalCheckFailedException:
        if patch and _get_component_record(component_id):
            return _component_changed(component_id)
        return _error(404, f"Component '{component_id}' not found")
    except Exception as exc:
        logger.exception("components_update failed")
        return _error(500, f"Failed to update component: {exc}")


def _handle_components_delete(
    component_id: str, event: Dict[str, Any], claims: Dict[str, Any]
) -> Dict[str, Any]:
    """DELETE /api/v1/coordination/components/{id} — delete a component (Cognito only)."""
    denied = _require_component_decider(claims)
    if denied:
        return denied
    ddb = _get_ddb()
    try:
        # ENC-TSK-U25-0F: deleting releases the component's claims in the same transaction.
        now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        delete_kwargs, written = _ownership_api.release_component(
            _HOST, component_id, "Delete",
            {
                "TableName": COMPONENTS_TABLE,
                "Key": {"component_id": {"S": component_id}},
                "ConditionExpression": "attribute_exists(component_id)",
            },
            now,
        )
        if not written:
            ddb.delete_item(**delete_kwargs)
        return _response(200, {"success": True, "deleted": component_id})
    except _ownership_api.Refused as refused:
        return refused.response(_HOST)
    except ddb.exceptions.ConditionalCheckFailedException:
        if _get_component_record(component_id):
            return _component_changed(component_id)
        return _error(404, f"Component '{component_id}' not found")
    except Exception as exc:
        logger.exception("components_delete failed")
        return _error(500, f"Failed to delete component: {exc}")


def _handle_capabilities() -> Dict[str, Any]:
    provider_secrets = _provider_secret_readiness()
    return _response(
        200,
        {
            "success": True,
            "capabilities": {
                "contract_version": "0.3.0",
                "interface_modes": sorted(_ENCELADUS_INTERFACE_MODES),
                "default_interface_mode": _ENCELADUS_DEFAULT_INTERFACE_MODE,
                "code_mode_tools": sorted(_ENCELADUS_CODE_MODE_TOOLS),
                "execution_modes": [
                    {
                        "mode": "preflight",
                        "supported": True,
                        "description": "Host-v2 connectivity + Enceladus context checks only.",
                    },
                    {
                        "mode": "codex_full_auto",
                        "supported": True,
                        "description": (
                            "Runs OpenAI Codex managed sessions through the Responses API "
                            "with governance context preloaded via Enceladus MCP resources."
                        ),
                    },
                    {
                        "mode": "codex_app_server",
                        "supported": True,
                        "description": (
                            "Runs OpenAI Codex managed sessions through the Responses API "
                            "with session resume/fork support and MCP governance preloading."
                        ),
                    },
                    {
                        "mode": "claude_headless",
                        "supported": ENABLE_CLAUDE_HEADLESS,
                        "description": "Runs Claude CLI headless on host-v2 (gated by env).",
                    },
                    {
                        "mode": "claude_agent_sdk",
                        "supported": True,
                        "description": "Claude Agent SDK managed session with structured completion events.",
                    },
                    {
                        "mode": "aws_step_function",
                        "supported": True,
                        "description": "AWS Step Functions / Lambda / CodeBuild native execution.",
                    },
                    {
                        "mode": "bedrock_agent",
                        "supported": bool(BEDROCK_AGENT_ID and BEDROCK_AGENT_ALIAS_ID),
                        "description": "AWS Bedrock Agent Runtime managed session execution.",
                    },
                ],
                "providers": {
                    "openai_codex": {
                        "status": provider_secrets["openai_codex"].get("secret_status"),
                        "managed_sessions": True,
                        "execution_modes": ["codex_full_auto", "codex_app_server"],
                        "default_model": DEFAULT_OPENAI_CODEX_MODEL,
                        "key_env_var": "CODEX_API_KEY",
                        "api_endpoint": f"{OPENAI_API_BASE_URL.rstrip('/')}/v1/responses",
                        "transport_by_mode": {
                            "codex_app_server": "openai_responses_api",
                            "codex_full_auto": "openai_responses_api",
                        },
                        "secret_ref_configured": provider_secrets["openai_codex"].get("secret_ref_configured"),
                        "secret_ref": provider_secrets["openai_codex"].get("secret_ref"),
                        "secret_arn": provider_secrets["openai_codex"].get("secret_arn"),
                        "rotation_policy": provider_secrets["openai_codex"].get("rotation_policy"),
                        "last_rotated": provider_secrets["openai_codex"].get("last_rotated"),
                        "next_rotation_due": provider_secrets["openai_codex"].get("next_rotation_due"),
                        "days_until_rotation_due": provider_secrets["openai_codex"].get("days_until_rotation_due"),
                        "rotation_warning": provider_secrets["openai_codex"].get("rotation_warning"),
                        "callback_mechanism": "Direct OpenAI Responses API response (synchronous)",
                        "governance_context_source": "enceladus_mcp_resources",
                        "mcp_server_configuration": {
                            "url": f"{COORDINATION_PUBLIC_BASE_URL.rstrip('/')}{COORDINATION_MCP_HTTP_PATH}",
                            "label": "Enceladus MCP Remote Gateway",
                            "transport": "streamable_http",
                            "auth_mode": "cognito_or_internal_key",
                            "auth_header": "X-Coordination-Internal-Key",
                            "interface_modes": sorted(_ENCELADUS_INTERFACE_MODES),
                            "default_interface_mode": _ENCELADUS_DEFAULT_INTERFACE_MODE,
                            "code_mode_tools": sorted(_ENCELADUS_CODE_MODE_TOOLS),
                            "server_instructions": _get_claude_deferred_tool_loading_capabilities().get(
                                "server_instructions", ""
                            ),
                            "access_token_secret_ref": provider_secrets["openai_codex"].get("secret_ref"),
                            "compatibility": {
                                "chatgpt_custom_gpt": True,
                                "managed_codex_sessions": True,
                            },
                        },
                    },
                    "claude_agent_sdk": {
                        "status": provider_secrets["claude_agent_sdk"].get("secret_status"),
                        "managed_sessions": True,
                        "execution_modes": ["claude_headless", "claude_agent_sdk"],
                        "key_env_var": "ANTHROPIC_API_KEY",
                        "default_model": DEFAULT_CLAUDE_AGENT_MODEL,
                        "api_version": ANTHROPIC_API_VERSION,
                        "governance_context_source": "enceladus_mcp_resources",
                        "default_permission_mode": "acceptEdits",
                        "permission_modes": sorted(_CLAUDE_PERMISSION_MODES),
                        "allowed_tools": sorted(_ENCELADUS_ALLOWED_TOOLS),
                        "allowed_raw_tools": sorted(_ENCELADUS_ALLOWED_RAW_TOOLS),
                        "interface_modes": sorted(_ENCELADUS_INTERFACE_MODES),
                        "default_interface_mode": _ENCELADUS_DEFAULT_INTERFACE_MODE,
                        "code_mode_tools": sorted(_ENCELADUS_CODE_MODE_TOOLS),
                        "model_routing": {
                            "task_complexities": sorted(_CLAUDE_VALID_TASK_COMPLEXITIES),
                            "routing_table": _CLAUDE_MODEL_ROUTING,
                            "description": "Set task_complexity in provider_preferences to auto-select model",
                        },
                        "features": {
                            "system_prompt": True,
                            "prompt_caching": {
                                "supported": True,
                                "default_ttl": CLAUDE_PROMPT_CACHE_TTL,
                                "description": "System prompts cached with ephemeral TTL",
                            },
                            "extended_thinking": {
                                "supported": True,
                                "adaptive_models": sorted(_CLAUDE_ADAPTIVE_THINKING_MODELS),
                                "budget_range": [CLAUDE_THINKING_BUDGET_MIN, CLAUDE_THINKING_BUDGET_MAX],
                                "default_budget": CLAUDE_THINKING_BUDGET_DEFAULT,
                            },
                            "deferred_tool_loading": _get_claude_deferred_tool_loading_capabilities(),
                            "streaming": True,
                            "token_counting": True,
                            "cost_attribution": True,
                        },
                        "secret_ref_configured": provider_secrets["claude_agent_sdk"].get("secret_ref_configured"),
                        "secret_ref": provider_secrets["claude_agent_sdk"].get("secret_ref"),
                        "secret_arn": provider_secrets["claude_agent_sdk"].get("secret_arn"),
                        "rotation_policy": provider_secrets["claude_agent_sdk"].get("rotation_policy"),
                        "last_rotated": provider_secrets["claude_agent_sdk"].get("last_rotated"),
                        "next_rotation_due": provider_secrets["claude_agent_sdk"].get("next_rotation_due"),
                        "days_until_rotation_due": provider_secrets["claude_agent_sdk"].get("days_until_rotation_due"),
                        "rotation_warning": provider_secrets["claude_agent_sdk"].get("rotation_warning"),
                        "callback_mechanism": "Direct Anthropic Messages API response (synchronous or streaming SSE)",
                    },
                    "aws_native": {
                        "status": "active",
                        "managed_sessions": False,
                        "execution_modes": ["aws_step_function"],
                        "callback_mechanism": "EventBridge event or SQS message",
                        "eventbridge_bus": CALLBACK_EVENTBRIDGE_BUS,
                        "detail_type": CALLBACK_EVENT_DETAIL_TYPE,
                    },
                    "aws_bedrock_agent": {
                        "status": "active" if (BEDROCK_AGENT_ID and BEDROCK_AGENT_ALIAS_ID) else "misconfigured",
                        "managed_sessions": True,
                        "execution_modes": ["bedrock_agent"],
                        "runtime_region": BEDROCK_AGENT_RUNTIME_REGION,
                        "agent_id": BEDROCK_AGENT_ID or None,
                        "agent_alias_id": BEDROCK_AGENT_ALIAS_ID or None,
                        "governance_context_source": BEDROCK_AGENT_INSTRUCTIONS_URI,
                        "callback_mechanism": "Direct Bedrock Agent Runtime response (synchronous)",
                    },
                },
                "host_v2": {
                    "instance_id": HOST_V2_INSTANCE_ID,
                    "project": HOST_V2_PROJECT,
                    "work_root": HOST_V2_WORK_ROOT,
                    "mcp_bootstrap": {
                        "mode": "setup_if_missing_once",
                        "profile_path": HOST_V2_MCP_PROFILE_PATH,
                        "marker_path": HOST_V2_MCP_MARKER_PATH,
                        "max_attempts": HOST_V2_MCP_BOOTSTRAP_MAX_ATTEMPTS,
                        "retry_backoff_seconds": list(HOST_V2_MCP_BOOTSTRAP_RETRY_BACKOFF_SECONDS),
                        "bootstrap_script": HOST_V2_MCP_BOOTSTRAP_SCRIPT,
                    },
                    "fleet_template": {
                        "enabled": HOST_V2_FLEET_ENABLED,
                        "ready": bool(HOST_V2_FLEET_LAUNCH_TEMPLATE_ID),
                        "launch_template_id": HOST_V2_FLEET_LAUNCH_TEMPLATE_ID,
                        "launch_template_version": HOST_V2_FLEET_LAUNCH_TEMPLATE_VERSION,
                        "user_data_template": HOST_V2_FLEET_USER_DATA_TEMPLATE,
                        "fallback_to_static": HOST_V2_FLEET_FALLBACK_TO_STATIC,
                        "max_active_dispatches": HOST_V2_FLEET_MAX_ACTIVE_DISPATCHES,
                        "readiness_timeout_seconds": HOST_V2_FLEET_READINESS_TIMEOUT_SECONDS,
                        "readiness_poll_seconds": HOST_V2_FLEET_READINESS_POLL_SECONDS,
                        "instance_ttl_seconds": HOST_V2_FLEET_INSTANCE_TTL_SECONDS,
                        "sweep_on_dispatch": HOST_V2_FLEET_SWEEP_ON_DISPATCH,
                        "sweep_grace_seconds": HOST_V2_FLEET_SWEEP_GRACE_SECONDS,
                        "auto_terminate_on_terminal": HOST_V2_FLEET_AUTO_TERMINATE_ON_TERMINAL,
                    },
                },
                "enceladus_mcp_profile": {
                    "installer": HOST_V2_ENCELADUS_MCP_INSTALLER,
                    "server_name": "enceladus",
                    "profile_path": HOST_V2_MCP_PROFILE_PATH,
                    "marker_path": HOST_V2_MCP_MARKER_PATH,
                    "mcp_server_configuration": {
                        "server_name": "enceladus",
                        "server_label": "Enceladus Governance & System Resource API",
                        "auth_mode": "profile_entry",
                        "description": "Stdio-based MCP server for agent sessions. Installed via .claude/mcp.json profile. Provides access to DynamoDB tracker (tasks/issues/features), projects, documents, governance resources, and deployment APIs.",
                        "transport": "stdio",
                        "tools_provided": 27,
                        "resources_provided": 3,
                        "remote_gateway": {
                            "url": f"{COORDINATION_PUBLIC_BASE_URL.rstrip('/')}{COORDINATION_MCP_HTTP_PATH}",
                            "transport": "streamable_http",
                            "auth_mode": "cognito_or_internal_key",
                            "auth_header": "X-Coordination-Internal-Key",
                            "methods_supported": [
                                "initialize",
                                "ping",
                                "tools/list",
                                "tools/call",
                                "resources/list",
                                "resources/templates/list",
                                "resources/read",
                            ],
                            "compatibility": {
                                "chatgpt_custom_gpt": True,
                                "managed_codex_sessions": True,
                            },
                        },
                    },
                },
                "callback": {
                    "endpoint": "POST /api/v1/coordination/requests/{requestId}/callback",
                    "auth": "X-Coordination-Callback-Token header",
                    "supported_providers": sorted(_VALID_PROVIDERS),
                    "eventbridge_ingestion": {
                        "bus": CALLBACK_EVENTBRIDGE_BUS,
                        "source": CALLBACK_EVENT_SOURCE,
                        "detail_type": CALLBACK_EVENT_DETAIL_TYPE,
                    },
                    "sqs_ingestion": {
                        "configured": bool(CALLBACK_SQS_QUEUE_URL),
                    },
                    "multi_dispatch_support": True,
                },
                "reliability_controls": {
                    "idempotency_window_seconds": IDEMPOTENCY_WINDOW_SECONDS,
                    "idempotency_index": COORDINATION_GSI_IDEMPOTENCY,
                    "max_dispatch_attempts": MAX_DISPATCH_ATTEMPTS,
                    "retry_backoff_seconds": list(_RETRY_BACKOFF_SECONDS),
                    "retriable_failure_classes": sorted(_RETRIABLE_FAILURE_CLASSES),
                    "non_retriable_failure_classes": sorted(_NON_RETRIABLE_FAILURE_CLASSES),
                    "lock_ttl_buffer_seconds": DISPATCH_LOCK_BUFFER_SECONDS,
                    "dead_letter_timeout_multiplier": DEAD_LETTER_TIMEOUT_MULTIPLIER,
                },
                "intake": {
                    "debounce_window_seconds": DEBOUNCE_WINDOW_SECONDS,
                    "dedup_by": "record_id_overlap",
                    "merge_behavior": {
                        "initiative_title": "concatenate_with_plus",
                        "outcomes": "union_dedup",
                        "constraints": "deep_merge_latest_wins",
                        "related_record_ids": "union_set",
                    },
                    "promotion": "on_read",
                },
                "mcp_remote_gateway": {
                    "url": f"{COORDINATION_PUBLIC_BASE_URL.rstrip('/')}{COORDINATION_MCP_HTTP_PATH}",
                    "transport": "streamable_http",
                    "auth_mode": "cognito_or_internal_key",
                    "auth_header": "X-Coordination-Internal-Key",
                    "compatibility": {
                        "chatgpt_custom_gpt": True,
                        "managed_codex_sessions": True,
                    },
                },
                "deterministic_completion_path": "GET /api/v1/coordination/requests/{requestId}",
            },
        },
    )


def _handle_create_request(event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    try:
        body = _json_body(event)
    except ValueError as exc:
        return _error(400, str(exc))

    project_id = str(body.get("project_id") or "").strip()
    initiative_title = str(body.get("initiative_title") or "").strip()
    requestor_session_id = str(body.get("requestor_session_id") or "").strip()

    if not project_id:
        return _error(400, "Missing required field 'project_id'")
    if not initiative_title:
        return _error(400, "Missing required field 'initiative_title'")
    if len(initiative_title) > MAX_TITLE_LENGTH:
        return _error(400, f"'initiative_title' exceeds max length ({MAX_TITLE_LENGTH})")
    if not requestor_session_id:
        return _error(400, "Missing required field 'requestor_session_id'")

    try:
        outcomes = _normalize_outcomes(body.get("outcomes"))
        constraints = _validate_constraints(body.get("constraints"))
        # v0.3: accept both 'provider_preferences' and legacy 'provider_session'
        provider_prefs_raw = body.get("provider_preferences") or body.get("provider_session")
        provider_session = _validate_provider_session(provider_prefs_raw)
        execution_mode = _coerce_execution_mode(body.get("execution_mode"))
        _load_project_meta(project_id)
    except (ValueError, RuntimeError) as exc:
        return _error(400, str(exc))

    # v0.3: optional callback_config from requestor
    callback_config = body.get("callback_config")
    if callback_config is not None:
        if not isinstance(callback_config, dict):
            return _error(400, "'callback_config' must be an object")

    explicit_idempotency = body.get("idempotency_key")
    if explicit_idempotency is not None and not isinstance(explicit_idempotency, str):
        return _error(400, "'idempotency_key' must be a string when provided")

    try:
        idempotency_key = _derive_idempotency_key(
            project_id=project_id,
            initiative_title=initiative_title,
            outcomes=outcomes,
            requestor_session_id=requestor_session_id,
            explicit=explicit_idempotency,
        )
    except ValueError as exc:
        return _error(400, str(exc))

    existing = _find_recent_by_idempotency(project_id, idempotency_key)
    if existing and existing.get("state") in {"intake_received", "queued", "dispatching", "running", "succeeded"}:
        return _response(
            200,
            {
                "success": True,
                "reused": True,
                "request": _redact_request(existing),
            },
        )

    # --- Intake debounce: on-read promotion of expired intake_received requests ---
    try:
        promoted = _promote_expired_intake_requests(project_id)
        if promoted:
            logger.info("[INFO] promoted %d expired intake request(s): %s", len(promoted), promoted)
    except Exception as exc:
        logger.warning("intake promotion during create failed (non-fatal): %s", exc)

    # --- Intake debounce: record-ID dedup check ---
    now_epoch = _unix_now()
    incoming_record_ids = _extract_record_ids_from_body(body)

    if incoming_record_ids:
        dedup_match = _find_dedup_match(project_id, incoming_record_ids, now_epoch)
        if dedup_match:
            try:
                merged = _merge_requests(dedup_match, body, requestor_session_id)
                _update_request(merged)
                logger.info(
                    "[INFO] merged incoming request into %s (overlapping IDs: %s)",
                    merged["request_id"],
                    incoming_record_ids & _extract_record_ids_from_request(dedup_match),
                )
                return _response(
                    200,
                    {
                        "success": True,
                        "request": _redact_request(merged),
                        "merged_with": merged["request_id"],
                    },
                )
            except Exception as exc:
                logger.warning("dedup merge failed (proceeding with new request): %s", exc)

    # --- Create new coordination request in intake_received state ---
    request_id = _new_request_id()
    now = _now_z()
    now_epoch = _unix_now()
    callback_token = _new_callback_token()
    callback_expiry_epoch = now_epoch + CALLBACK_TOKEN_TTL_SECONDS
    skip_debounce = bool(body.get("skip_debounce", False))
    debounce_expires_epoch = 0 if skip_debounce else (now_epoch + DEBOUNCE_WINDOW_SECONDS)
    idempotency_expires_epoch = now_epoch + IDEMPOTENCY_WINDOW_SECONDS
    debounce_expires_iso = (
        dt.datetime.fromtimestamp(debounce_expires_epoch, tz=dt.timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
    )

    assigned_to = str(body.get("assigned_to") or "AGENT-003")

    try:
        decomposition = _resolve_request_tracker_artifacts(
            project_id=project_id,
            initiative_title=initiative_title,
            outcomes=outcomes,
            request_id=request_id,
            assigned_to=assigned_to,
            related_record_ids=sorted(incoming_record_ids) if incoming_record_ids else [],
        )
    except Exception as exc:
        logger.exception("decomposition failed")
        return _error(500, f"Failed creating tracker decomposition artifacts: {exc}")

    item = {
        "request_id": request_id,
        "project_id": project_id,
        "initiative_title": initiative_title,
        "outcomes": outcomes,
        "constraints": constraints,
        "requestor_session_id": requestor_session_id,
        "related_record_ids": sorted(incoming_record_ids) if incoming_record_ids else [],
        "request_timestamp": now,
        "created_at": now,
        "updated_at": now,
        "created_epoch": now_epoch,
        "updated_epoch": now_epoch,
        "state": _STATE_INTAKE_RECEIVED,
        "state_history": [
            {
                "timestamp": now,
                "from": None,
                "to": _STATE_INTAKE_RECEIVED,
                "reason": "Request created — entering debounce window",
            }
        ],
        "debounce_window_expires_epoch": debounce_expires_epoch,
        "debounce_window_expires": debounce_expires_iso,
        "source_sessions": [requestor_session_id],
        "source_requests": [],
        "execution_mode": execution_mode,
        "execution_provider": "host_v2",
        "idempotency_key": idempotency_key,
        "idempotency_expires_epoch": idempotency_expires_epoch,
        "ttl_epoch": idempotency_expires_epoch,
        "sync_version": 1,
        "dispatch_attempts": 0,
        "lock_expires_epoch": 0,
        "provider_session": provider_session,
        "callback_token": callback_token,
        "callback_token_expires_epoch": callback_expiry_epoch,
        "created_by": claims.get("email") or claims.get("cognito:username") or "unknown",
        "feature_id": decomposition["feature_id"],
        "task_ids": decomposition["task_ids"],
        "issue_ids": decomposition["issue_ids"],
        "dispatch_target_task_ids": decomposition.get("dispatch_target_task_ids") or [],
        "acceptance_criteria": decomposition["acceptance_criteria"],
        "governance_hash": decomposition.get("governance_hash"),
        "result": None,
        "dispatch_outcomes": {},
        "callback_config": callback_config or {},
        "mcp": {
            "last_create": _mcp.coordination_request_create(
                request_id=request_id,
                project_id=project_id,
                state=_STATE_INTAKE_RECEIVED,
                requestor_session_id=requestor_session_id,
            )
        },
    }

    try:
        _put_request(item)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            return _error(409, "Coordination request ID collision; retry")
        logger.exception("put request failed")
        return _error(500, f"Failed persisting coordination request: {exc}")

    # ENC-FTR-083 Ph1 (ENC-TSK-I86) — Budget Hierarchy Controller. Log the
    # per-session budget allocation (four-scale token budgets + cognitive
    # temperature tuple) at DEBUG on every session init. Best-effort: never let
    # budget logging break request intake.
    try:
        log_session_budget_allocation(logger, request_id=request_id, project_id=project_id)
    except Exception:  # noqa: BLE001 — budget telemetry must never break session init
        logger.debug("budget allocation logging skipped (non-fatal)", exc_info=True)

    # ENC-FTR-083 Ph2 (ENC-TSK-I87) — corpus-budget alert ladder + corpus
    # token-usage telemetry. No-op unless a corpus-usage signal is configured
    # (BUDGET_CORPUS_USED_TOKENS env / AppConfig), so this stays silent in the
    # common case; when present it classifies the five-level ladder, publishes
    # NOTICE+ alerts to SNS, and emits the CorpusTokenUsage CloudWatch metric.
    # Best-effort: never let budget telemetry break request intake.
    try:
        evaluate_corpus_budget(logger, request_id=request_id, project_id=project_id)
    except Exception:  # noqa: BLE001 — budget telemetry must never break session init
        logger.debug("corpus budget evaluation skipped (non-fatal)", exc_info=True)

    if decomposition.get("feature_id"):
        _append_tracker_history(
            decomposition["feature_id"],
            "worklog",
            f"Coordination request {request_id} intake_received (debounce expires {debounce_expires_iso})",
            governance_hash=decomposition.get("governance_hash"),
            coordination_request_id=request_id,
        )

    # --- skip_debounce: auto-promote to queued and dispatch immediately ---
    if skip_debounce:
        try:
            item = _append_state_transition(
                item, _STATE_QUEUED, "skip_debounce: auto-promoted from intake_received"
            )
            item = _ensure_request_dispatch_plan(item, persist=False)
            _update_request(item)
            logger.info("[INFO] skip_debounce: auto-promoted %s to queued, dispatching", request_id)

            synthetic_event = {
                "requestContext": {"http": {"method": "POST", "path": f"/api/v1/coordination/requests/{request_id}/dispatch"}},
                "body": "{}",
            }
            dispatch_result = _handle_dispatch_request(synthetic_event, request_id)
            logger.info("[INFO] skip_debounce: dispatch result for %s: %s", request_id, dispatch_result.get("statusCode"))
        except Exception as exc:
            logger.warning("skip_debounce auto-dispatch failed for %s: %s", request_id, exc)

    return _response(
        201,
        {
            "success": True,
            "request": {
                **_redact_request(item),
                "debounce_window_expires": debounce_expires_iso,
                "merged_with": None,
            },
        },
    )


def _handle_get_request(request_id: str) -> Dict[str, Any]:
    try:
        request = _get_request(request_id)
    except Exception as exc:
        return _error(500, f"Failed reading request: {exc}")

    if not request:
        return _error(404, f"Request '{request_id}' not found")

    # --- Intake debounce: on-read promotion of expired intake_received requests ---
    project_id = request.get("project_id")
    if project_id:
        try:
            promoted = _promote_expired_intake_requests(project_id)
            if promoted:
                logger.info("[INFO] on-read promoted %d intake request(s): %s", len(promoted), promoted)
                # Re-read the request if it was among those promoted
                if request_id in promoted:
                    request = _get_request(request_id) or request
        except Exception as exc:
            logger.warning("intake promotion during get failed (non-fatal): %s", exc)

    try:
        request = _refresh_request_from_ssm(request)
    except Exception as exc:
        logger.exception("ssm refresh failed")
        return _error(500, f"Failed refreshing request status: {exc}")

    request.setdefault("mcp", {})
    request["mcp"]["last_get"] = _mcp.coordination_request_get(request_id=request_id)
    return _response(200, {"success": True, "request": _redact_request(request)})


def _handle_dispatch_request(event: Dict[str, Any], request_id: str) -> Dict[str, Any]:
    request = _get_request(request_id)
    if not request:
        return _error(404, f"Request '{request_id}' not found")

    if request.get("state") == _STATE_INTAKE_RECEIVED:
        debounce_expires_epoch = int(request.get("debounce_window_expires_epoch") or 0)
        retry_in = max(0, debounce_expires_epoch - _unix_now()) if debounce_expires_epoch else 0
        return _error(
            409,
            "Request is still in debounce window",
            code="DEBOUNCE_ACTIVE",
            retryable=True,
            request=_redact_request(request),
            debounce_expires_epoch=debounce_expires_epoch or None,
            retry_in_seconds=retry_in,
        )

    if request.get("state") not in {"queued", "failed"}:
        return _error(
            409,
            f"Request state '{request.get('state')}' is not dispatchable",
            request=_redact_request(request),
        )

    dispatch_attempts = int(request.get("dispatch_attempts") or 0)
    if dispatch_attempts >= MAX_DISPATCH_ATTEMPTS:
        if request.get("state") == _STATE_QUEUED:
            _append_state_transition(
                request,
                "failed",
                "Dispatch cap reached",
                extra={"reason": "max_attempts_exceeded", "max_attempts": MAX_DISPATCH_ATTEMPTS},
            )
        request["result"] = {
            "summary": "Dispatch attempts exceeded max threshold",
            "failure_class": "max_attempts_exceeded",
        }
        _move_to_dead_letter(request, "Retries exhausted (max_attempts_exceeded)", failure_class="max_attempts_exceeded")
        _update_request(request)
        _finalize_tracker_from_request(request)
        return _error(
            409,
            "Dispatch attempts exceeded max threshold",
            max_attempts=MAX_DISPATCH_ATTEMPTS,
            request=_redact_request(request),
        )

    try:
        body = _json_body(event)
    except ValueError as exc:
        return _error(400, str(exc))

    try:
        provider_prefs_raw = body.get("provider_preferences") or body.get("provider_session")
        provider_session = _validate_provider_session(provider_prefs_raw)
    except ValueError as exc:
        return _error(400, str(exc))

    if request.get("state") == _STATE_QUEUED:
        try:
            request = _ensure_request_dispatch_plan(request, persist=True)
        except Exception as exc:
            logger.warning(
                "dispatch_plan generation before dispatch failed for %s (falling back to legacy routing): %s",
                request_id,
                exc,
            )

    requested_dispatch_id = str(body.get("dispatch_id") or "").strip()
    if requested_dispatch_id and not re.fullmatch(r"[A-Za-z0-9-]{6,64}", requested_dispatch_id):
        return _error(400, "'dispatch_id' must match [A-Za-z0-9-]{6,64}")

    plan_entry = None
    try:
        plan_entry = _resolve_dispatch_entry_from_plan(request, requested_dispatch_id)
    except ValueError as exc:
        return _error(400, str(exc))
    except RuntimeError as exc:
        return _error(409, str(exc), request=_redact_request(request))

    planned_provider = ""
    if plan_entry:
        dispatch_id = str(plan_entry.get("dispatch_id") or "").strip()
        if not dispatch_id:
            return _error(500, "Dispatch plan entry is missing dispatch_id")
        if not re.fullmatch(r"[A-Za-z0-9-]{6,64}", dispatch_id):
            return _error(500, f"Dispatch plan entry has invalid dispatch_id '{dispatch_id}'")

        planned_provider = str(plan_entry.get("provider") or "").strip().lower()
        try:
            execution_mode = _coerce_execution_mode(
                plan_entry.get("execution_mode") or body.get("execution_mode") or request.get("execution_mode")
            )
        except ValueError as exc:
            return _error(400, str(exc))

        requested_mode_raw = str(body.get("execution_mode") or "").strip()
        if requested_mode_raw:
            try:
                requested_mode = _coerce_execution_mode(requested_mode_raw)
            except ValueError as exc:
                return _error(400, str(exc))
            if requested_mode != execution_mode:
                return _error(
                    409,
                    f"Dispatch '{dispatch_id}' is pinned to execution_mode '{execution_mode}' by dispatch_plan",
                    requested_execution_mode=requested_mode,
                    plan_execution_mode=execution_mode,
                )

        provider_config = plan_entry.get("provider_config") or {}
        if isinstance(provider_config, dict):
            merged_provider_session = {
                **(request.get("provider_session") or {}),
                **provider_session,
            }
            for key in ("model", "thread_id", "fork_from_thread_id", "max_turns", "bedrock_config"):
                value = provider_config.get(key)
                if value not in (None, ""):
                    merged_provider_session[key] = value
            provider_session = merged_provider_session
    else:
        try:
            execution_mode = _coerce_execution_mode(body.get("execution_mode") or request.get("execution_mode"))
        except ValueError as exc:
            return _error(400, str(exc))
        dispatch_id = requested_dispatch_id or _new_dispatch_id()

    preflight = _lambda_provider_preflight(execution_mode, timeout_seconds=5)
    if not preflight.get("passed"):
        failed = next((item for item in preflight.get("results", []) if not item.get("ok")), {})
        error_payload = {
            "stage": "provider_preflight",
            "provider": failed.get("provider"),
            "secret_ref": failed.get("secret_ref"),
            "secret_arn": failed.get("secret_arn") or failed.get("secret_ref"),
            "failure_reason": failed.get("failure_reason"),
            "timestamp": failed.get("checked_at") or _now_z(),
        }
        logger.error("[ERROR] %s", json.dumps(error_payload, sort_keys=True))
        return _error(
            409,
            "Provider preflight failed",
            preflight=preflight,
            provider=error_payload["provider"],
            secret_arn=error_payload["secret_arn"],
            failure_reason=error_payload["failure_reason"],
            timestamp=error_payload["timestamp"],
        )

    prompt = body.get("prompt")
    if prompt is not None and not isinstance(prompt, str):
        return _error(400, "'prompt' must be a string when provided")
    allow_host_concurrency_override = bool(body.get("allow_host_concurrency_override"))
    host_allocation = str(body.get("host_allocation") or "auto").strip().lower()
    if host_allocation not in {"auto", "static", "fleet"}:
        return _error(400, "'host_allocation' must be one of ['auto', 'static', 'fleet']")
    if not re.fullmatch(r"[A-Za-z0-9-]{6,64}", dispatch_id):
        return _error(400, "'dispatch_id' must match [A-Za-z0-9-]{6,64}")

    now = _now_z()
    now_epoch = _unix_now()
    lock_expires_epoch = now_epoch + HOST_V2_TIMEOUT_SECONDS + DISPATCH_LOCK_BUFFER_SECONDS
    current_attempt = dispatch_attempts + 1

    try:
        direct_dispatch_mode = execution_mode in {
            "claude_agent_sdk",
            "codex_app_server",
            "codex_full_auto",
            "bedrock_agent",
        }
        uses_host_dispatch = not direct_dispatch_mode
        uses_fleet_dispatch = uses_host_dispatch and host_allocation in {"auto", "fleet"} and _fleet_launch_ready()
        if uses_host_dispatch and not allow_host_concurrency_override:
            project_id = str(request.get("project_id") or "")
            if uses_fleet_dispatch:
                active_host_dispatches = _count_active_host_dispatches(
                    project_id,
                    current_request_id=request_id,
                )
                if (
                    HOST_V2_FLEET_MAX_ACTIVE_DISPATCHES > 0
                    and active_host_dispatches >= HOST_V2_FLEET_MAX_ACTIVE_DISPATCHES
                ):
                    return _error(
                        409,
                        "Fleet capacity limit reached for host-backed dispatches",
                        active_host_dispatches=active_host_dispatches,
                        max_active_host_dispatches=HOST_V2_FLEET_MAX_ACTIVE_DISPATCHES,
                    )
            else:
                active_host_dispatch = _find_active_host_dispatch(
                    project_id,
                    request_id,
                    instance_id=HOST_V2_INSTANCE_ID,
                )
                if active_host_dispatch:
                    return _error(
                        409,
                        "Active host dispatch exists for this project",
                        active_dispatch=active_host_dispatch,
                    )

        if not _acquire_dispatch_lock(request_id, lock_expires_epoch):
            return _error(409, "Request is already locked for dispatch", lock_expires_epoch=request.get("lock_expires_epoch"))

        _append_state_transition(
            request,
            _STATE_DISPATCHING,
            "Dispatch requested",
            extra={"execution_mode": execution_mode},
        )

        if provider_session:
            request["provider_session"] = {
                **(request.get("provider_session") or {}),
                **provider_session,
            }

        require_related_mutation_guard = _requires_related_record_mutation_guard(
            request,
            execution_mode,
        )
        related_snapshots_before: Dict[str, Optional[Dict[str, Any]]] = {}
        if require_related_mutation_guard:
            related_snapshots_before = _collect_tracker_snapshots(
                request.get("related_record_ids") or []
            )

        dispatch_meta: Optional[Dict[str, Any]] = None
        if execution_mode == "claude_agent_sdk":
            is_batch = bool((request.get("provider_session") or {}).get("batch_eligible"))
            if is_batch:
                request["batch_context"] = {
                    **(request.get("batch_context") or {}),
                    "batch_eligible": True,
                    "batch_submitted_at": now,
                    "batch_max_timeout_hours": 24,
                    "cost_savings_estimate": "50%",
                }
                dispatch_meta = _dispatch_claude_batch_api(
                    request=request,
                    prompt=prompt,
                    dispatch_id=dispatch_id,
                )
        if dispatch_meta is None:
            _ensure_provider_adapters_wired()
            dispatch_meta = dispatch_via_provider_adapter(
                execution_mode,
                request,
                prompt,
                dispatch_id,
            )
        if dispatch_meta is None:
            dispatch_meta = _send_dispatch(
                request,
                execution_mode=execution_mode,
                prompt=prompt,
                dispatch_id=dispatch_id,
                host_allocation=host_allocation,
            )

        request.setdefault("mcp", {})
        request["mcp"]["last_dispatch"] = _mcp.coordination_request_dispatch(
            request_id=request_id,
            execution_mode=execution_mode,
            provider_session=request.get("provider_session") or {},
        )

        running_reason = "SSM dispatch accepted"
        running_extra: Dict[str, Any] = {"command_id": dispatch_meta.get("command_id")}
        running_provider = planned_provider or "host_v2"
        running_summary = f"Dispatch started (command_id={dispatch_meta.get('command_id')})"
        if execution_mode == "claude_agent_sdk":
            running_reason = "Claude API dispatch accepted"
            running_extra = {"execution_id": dispatch_meta.get("execution_id")}
            running_provider = planned_provider or "claude_agent_sdk"
            running_summary = f"Dispatch started (execution_id={dispatch_meta.get('execution_id')})"
        elif execution_mode in {"codex_app_server", "codex_full_auto"}:
            running_reason = "OpenAI Responses API dispatch accepted"
            running_extra = {"execution_id": dispatch_meta.get("execution_id")}
            running_provider = planned_provider or "openai_codex"
            running_summary = f"Dispatch started (execution_id={dispatch_meta.get('execution_id')})"
        elif execution_mode == "bedrock_agent":
            running_reason = "Bedrock Agent API dispatch accepted"
            running_extra = {"execution_id": dispatch_meta.get("execution_id")}
            running_provider = planned_provider or "aws_bedrock_agent"
            running_summary = f"Dispatch started (execution_id={dispatch_meta.get('execution_id')})"
        else:
            running_extra.update(
                {
                    "instance_id": dispatch_meta.get("instance_id"),
                    "host_kind": dispatch_meta.get("host_kind"),
                }
            )
            running_summary = (
                f"Dispatch started (command_id={dispatch_meta.get('command_id')}, "
                f"instance_id={dispatch_meta.get('instance_id')}, host_kind={dispatch_meta.get('host_kind')})"
            )

        _append_state_transition(
            request,
            _STATE_RUNNING,
            running_reason,
            extra=running_extra,
        )

        request["dispatch"] = dispatch_meta
        request["execution_mode"] = execution_mode
        request["execution_provider"] = running_provider
        request["dispatch_attempts"] = current_attempt
        request["lock_expires_epoch"] = lock_expires_epoch
        request["dispatch_started_epoch"] = now_epoch
        request["lambda_provider_preflight"] = preflight
        request["updated_at"] = now
        request["updated_epoch"] = now_epoch
        request.pop("next_retry_epoch", None)
        request.pop("retry_plan", None)
        request = _append_dispatch_worklog(
            request,
            dispatch_id=dispatch_id,
            provider=running_provider,
            execution_mode=execution_mode,
            outcome_state="running",
            summary=running_summary,
            start_ts=str(dispatch_meta.get("sent_at") or now),
            end_ts=str(dispatch_meta.get("sent_at") or now),
        )

        if execution_mode in {"claude_agent_sdk", "codex_app_server", "codex_full_auto", "bedrock_agent"}:
            provider_result = dispatch_meta.get("provider_result") or {}
            terminal_state = str(dispatch_meta.get("status") or "succeeded").strip().lower()

            if terminal_state == "running":
                request["updated_at"] = now
                request["updated_epoch"] = now_epoch
                _update_request(request)
                return _response(
                    202,
                    {
                        "success": True,
                        "request": _redact_request(request),
                        "dispatch": dispatch_meta,
                        "plan_status": _compute_plan_status(request),
                    },
                )

            if terminal_state not in _VALID_TERMINAL_STATES:
                terminal_state = "succeeded"

            if (
                terminal_state == "succeeded"
                and require_related_mutation_guard
            ):
                related_snapshots_after = _collect_tracker_snapshots(
                    request.get("related_record_ids") or []
                )
                records_mutated, changed_record_ids = _related_records_mutated(
                    related_snapshots_before,
                    related_snapshots_after,
                )
                provider_result["related_record_mutation_guard"] = {
                    "required": True,
                    "mutated": records_mutated,
                    "changed_record_ids": changed_record_ids,
                    "monitored_record_ids": sorted(related_snapshots_after.keys()),
                }
                if not records_mutated:
                    logger.warning(
                        "Direct provider dispatch produced no related tracker mutations request_id=%s dispatch_id=%s mode=%s",
                        request_id,
                        dispatch_id,
                        execution_mode,
                    )
                    terminal_state = "failed"
                    provider_result["failure_class"] = "no_effect"
                    provider_result["response_status"] = "no_effect"
                    provider_result["summary"] = (
                        "Direct provider dispatch returned completion but made no updates to related tracker records. "
                        "Marked failed to prevent false-success completion."
                    )[:2000]

            dispatch_meta["status"] = terminal_state
            dispatch_meta["provider_result"] = provider_result

            if execution_mode == "claude_agent_sdk":
                provider_label = "Claude API request"
            elif execution_mode == "bedrock_agent":
                provider_label = "Bedrock Agent request"
            else:
                provider_label = "OpenAI Responses request"
            terminal_summary = str(
                provider_result.get("summary")
                or (
                    f"{provider_label} completed"
                    if terminal_state == "succeeded"
                    else f"{provider_label} failed"
                )
            )[:2000]
            _append_state_transition(
                request,
                terminal_state,
                f"{provider_label} {terminal_state}",
                extra={
                    "execution_id": dispatch_meta.get("execution_id"),
                    "request_id": provider_result.get("request_id"),
                    "status": provider_result.get("response_status") or provider_result.get("stop_reason"),
                },
            )
            if execution_mode == "claude_agent_sdk":
                request["provider_session"] = {
                    **(request.get("provider_session") or {}),
                    "provider": "claude_agent_sdk",
                    "session_id": provider_result.get("session_id"),
                    "fork_from_session_id": provider_result.get("fork_from_session_id"),
                    "model": provider_result.get("model"),
                    "permission_mode": provider_result.get("permission_mode"),
                    "allowed_tools": provider_result.get("allowed_tools"),
                    "completed_at": provider_result.get("completed_at"),
                    "execution_id": dispatch_meta.get("execution_id"),
                }
                result_provider = "claude_agent_sdk"
                result_details = {
                    "provider_result": provider_result,
                    "transport": dispatch_meta.get("transport"),
                    "api_endpoint": dispatch_meta.get("api_endpoint"),
                    "request_id": provider_result.get("request_id"),
                    "usage": provider_result.get("usage"),
                    "stop_reason": provider_result.get("stop_reason"),
                }
                release_reason = "claude_api_terminal"
            elif execution_mode in {"codex_app_server", "codex_full_auto"}:
                request["provider_session"] = {
                    **(request.get("provider_session") or {}),
                    "provider": "openai_codex",
                    "session_id": provider_result.get("session_id")
                    or provider_result.get("thread_id")
                    or provider_result.get("provider_session_id"),
                    "thread_id": provider_result.get("thread_id") or provider_result.get("session_id"),
                    "fork_from_thread_id": provider_result.get("fork_from_session_id"),
                    "provider_session_id": provider_result.get("provider_session_id"),
                    "model": provider_result.get("model"),
                    "completed_at": provider_result.get("completed_at"),
                    "execution_id": dispatch_meta.get("execution_id"),
                }
                result_provider = "openai_codex"
                result_details = {
                    "provider_result": provider_result,
                    "transport": dispatch_meta.get("transport"),
                    "api_endpoint": dispatch_meta.get("api_endpoint"),
                    "request_id": provider_result.get("request_id"),
                    "usage": provider_result.get("usage"),
                    "response_status": provider_result.get("response_status"),
                }
                release_reason = "openai_api_terminal"
            else:
                request["provider_session"] = {
                    **(request.get("provider_session") or {}),
                    "provider": "aws_bedrock_agent",
                    "session_id": provider_result.get("session_id"),
                    "thread_id": provider_result.get("thread_id") or provider_result.get("session_id"),
                    "provider_session_id": provider_result.get("provider_session_id"),
                    "agent_id": provider_result.get("agent_id"),
                    "agent_alias_id": provider_result.get("agent_alias_id"),
                    "completed_at": provider_result.get("completed_at"),
                    "execution_id": dispatch_meta.get("execution_id"),
                }
                result_provider = "aws_bedrock_agent"
                result_details = {
                    "provider_result": provider_result,
                    "transport": dispatch_meta.get("transport"),
                    "api_endpoint": dispatch_meta.get("api_endpoint"),
                    "request_id": provider_result.get("request_id"),
                    "response_status": provider_result.get("response_status"),
                    "trace_count": provider_result.get("trace_count"),
                }
                release_reason = "bedrock_agent_terminal"
            request = _append_dispatch_worklog(
                request,
                dispatch_id=dispatch_id,
                provider=result_provider,
                execution_mode=execution_mode,
                outcome_state=terminal_state,
                summary=terminal_summary,
                start_ts=str(dispatch_meta.get("sent_at") or now),
                end_ts=str(dispatch_meta.get("completed_at") or _now_z()),
            )
            request["result"] = _build_result_payload(
                request,
                state=terminal_state,
                summary=terminal_summary,
                execution_id=str(dispatch_meta.get("execution_id") or ""),
                provider=result_provider,
                details=result_details,
            )
            _release_dispatch_lock(request, release_reason)
            request = _cleanup_dispatch_host(request, release_reason)
            _update_request(request)
            _finalize_tracker_from_request(request)
            return _response(
                200,
                {
                    "success": terminal_state == "succeeded",
                    "request": _redact_request(request),
                },
            )

        _update_request(request)

        feature_id = request.get("feature_id")
        if feature_id:
            _append_tracker_history(
                feature_id,
                "worklog",
                (
                    f"Coordination request {request_id} dispatched: "
                    f"command_id={dispatch_meta.get('command_id')} mode={execution_mode}"
                ),
                governance_hash=request.get("governance_hash"),
                coordination_request_id=request_id,
                dispatch_id=str(dispatch_meta.get("dispatch_id") or ""),
                provider=str((request.get("provider_session") or {}).get("provider") or request.get("execution_provider") or ""),
            )

        for tid in request.get("task_ids") or []:
            # ENC-ISS-282: SSM dispatch advances task open -> in-progress.
            _set_tracker_status(
                tid,
                "in-progress",
                f"Coordination request {request_id} running via SSM",
                "open",
                governance_hash=request.get("governance_hash"),
                coordination_request_id=request_id,
                dispatch_id=str(dispatch_meta.get("dispatch_id") or ""),
                provider=str((request.get("provider_session") or {}).get("provider") or request.get("execution_provider") or ""),
            )

    except Exception as exc:
        logger.exception("dispatch failed")
        failure_class, retryable = _classify_dispatch_failure(exc)
        retryable = retryable and failure_class in _RETRIABLE_FAILURE_CLASSES
        request["dispatch_attempts"] = current_attempt
        request["result"] = {
            "summary": f"Dispatch failed: {exc}",
            "failure_class": failure_class,
            "retryable": retryable,
        }
        request = _append_dispatch_worklog(
            request,
            dispatch_id=dispatch_id,
            provider=(
                planned_provider
                or (
                    "claude_agent_sdk"
                    if execution_mode == "claude_agent_sdk"
                    else ("openai_codex" if execution_mode in {"codex_app_server", "codex_full_auto"} else "host_v2")
                )
            ),
            execution_mode=execution_mode,
            outcome_state="failed",
            summary=f"Dispatch failed before remote execution: {exc}",
            start_ts=now,
            end_ts=_now_z(),
        )

        if request.get("state") == _STATE_DISPATCHING:
            if retryable and current_attempt < MAX_DISPATCH_ATTEMPTS:
                retry_in = _retry_backoff_seconds(current_attempt)
                _append_state_transition(
                    request,
                    _STATE_QUEUED,
                    f"Retriable dispatch failure ({failure_class}); retry scheduled",
                    extra={"retry_in_seconds": retry_in, "attempt": current_attempt, "max_attempts": MAX_DISPATCH_ATTEMPTS},
                )
                request["next_retry_epoch"] = now_epoch + retry_in
                request["retry_plan"] = {
                    "failure_class": failure_class,
                    "retry_in_seconds": retry_in,
                    "retriable_classes": sorted(_RETRIABLE_FAILURE_CLASSES),
                    "non_retriable_classes": sorted(_NON_RETRIABLE_FAILURE_CLASSES),
                }
                _release_dispatch_lock(request, "retry_scheduled")
                request = _cleanup_dispatch_host(request, "retry_scheduled")
                _update_request(request)
                return _response(
                    202,
                    {
                        "success": False,
                        "retry_scheduled": True,
                        "failure_class": failure_class,
                        "retry_in_seconds": retry_in,
                        "request": _redact_request(request),
                    },
                )

            _append_state_transition(
                request,
                "failed",
                "Dispatch failed",
                extra={"error": str(exc)[:1000], "failure_class": failure_class},
            )

        _release_dispatch_lock(request, "dispatch_failed")
        request = _cleanup_dispatch_host(request, "dispatch_failed")
        if retryable and current_attempt >= MAX_DISPATCH_ATTEMPTS:
            _move_to_dead_letter(request, "Retries exhausted after dispatch failures", failure_class=failure_class)
        _update_request(request)
        _finalize_tracker_from_request(request)
        if retryable and current_attempt >= MAX_DISPATCH_ATTEMPTS:
            return _error(409, "Dispatch retries exhausted", failure_class=failure_class, request=_redact_request(request))
        return _error(500, f"Dispatch failed: {exc}", failure_class=failure_class)

    return _response(
        202,
        {
            "success": True,
            "request": _redact_request(request),
        },
    )


def _handle_callback(event: Dict[str, Any], request_id: str) -> Dict[str, Any]:
    """v0.3 multi-provider callback handler.

    Accepts callbacks from Claude Agent SDK, OpenAI Codex, and AWS-native
    providers. Each provider's payload is normalized to the canonical schema
    before processing. Supports dispatch-level tracking for multi-dispatch plans.

    v0.3 additions:
    - 'dispatch_id' field identifies which dispatch within a plan is reporting
    - 'provider' field identifies the callback source for adapter selection
    - 'feed_updates' field carries items_modified for feed subscription delivery
    - Response includes 'plan_status' with completed/pending/failed counts
    """
    request = _get_request(request_id)
    if not request:
        return _error(404, f"Request '{request_id}' not found")

    # --- Auth: validate callback token ---
    headers = event.get("headers") or {}
    token = (
        headers.get("x-coordination-callback-token")
        or headers.get("X-Coordination-Callback-Token")
        or ""
    )

    expected = str(request.get("callback_token") or "")
    if not expected or token != expected:
        return _error(401, "Invalid callback token")

    if _unix_now() > int(request.get("callback_token_expires_epoch") or 0):
        return _error(401, "Callback token expired")

    # --- Parse body ---
    try:
        body = _json_body(event)
    except ValueError as exc:
        return _error(400, str(exc))

    # --- State guard ---
    if request.get("state") not in {"dispatching", "running"}:
        return _error(409, f"Cannot callback request in state '{request.get('state')}'")

    # --- Provider-specific normalization ---
    provider = str(body.get("provider") or "").strip().lower()
    if provider and provider not in _VALID_PROVIDERS:
        return _error(400, f"Unsupported provider '{provider}'. Allowed: {sorted(_VALID_PROVIDERS)}")

    if provider:
        normalized = _normalize_callback_body(body, provider)
    else:
        # Legacy v0.2 callback — no provider normalization
        normalized = body

    next_state = str(normalized.get("state") or "").strip().lower()
    if next_state not in _VALID_TERMINAL_STATES:
        return _error(400, f"'state' must be one of {sorted(_VALID_TERMINAL_STATES)}")

    dispatch_id = str(normalized.get("dispatch_id") or "").strip()
    summary = str(normalized.get("summary") or "")[:2000]
    execution_id = str(normalized.get("execution_id") or "")
    details = normalized.get("details") or {}
    feed_updates = normalized.get("feed_updates") or {}
    feed_updates = normalized.get("feed_updates") or {}
    effective_provider = str(normalized.get("provider") or provider or "unknown")
    if effective_provider in {"openai_codex", "claude_agent_sdk"} and isinstance(details, dict):
        _update_provider_session_from_callback(
            request,
            provider=effective_provider,
            execution_id=execution_id,
            details=details,
        )

    try:
        # --- Dispatch-level outcome tracking (v0.3) ---
        if dispatch_id:
            _update_dispatch_outcome(
                request=request,
                dispatch_id=dispatch_id,
                state=next_state,
                summary=summary,
                execution_id=execution_id,
                provider=effective_provider,
                details=details,
            )

            # Evaluate if all dispatches are complete
            plan_terminal = _evaluate_plan_terminal_state(request)
            if plan_terminal:
                # All dispatches done — transition the request to terminal state
                _append_state_transition(
                    request,
                    plan_terminal,
                    f"All dispatches completed (plan terminal: {plan_terminal})",
                    extra={
                        "dispatch_id": dispatch_id,
                        "execution_id": execution_id,
                        "provider": effective_provider,
                        "plan_status": _compute_plan_status(request),
                    },
                )
                timeout_failure = plan_terminal == "failed" and _is_timeout_failure("", "", summary)
                request = _append_dispatch_worklog(
                    request,
                    dispatch_id=dispatch_id,
                    provider=effective_provider,
                    execution_mode=_lookup_dispatch_execution_mode(request, dispatch_id),
                    outcome_state=next_state,
                    summary=summary or f"Dispatch callback: {next_state}",
                )
                request["result"] = _build_result_payload(
                    request,
                    state=plan_terminal,
                    summary=summary or f"Plan completed: {plan_terminal}",
                    execution_id=execution_id or None,
                    provider=effective_provider,
                    details=details,
                    feed_updates=feed_updates,
                    reason="timeout" if timeout_failure else None,
                )
                _release_dispatch_lock(request, "callback_terminal")
                request = _cleanup_dispatch_host(request, "callback_terminal")
                _update_request(request)
                _finalize_tracker_from_request(request)
            else:
                # More dispatches pending — stay in 'running', persist outcome
                request["updated_at"] = _now_z()
                request["updated_epoch"] = _unix_now()
                request = _append_dispatch_worklog(
                    request,
                    dispatch_id=dispatch_id,
                    provider=effective_provider,
                    execution_mode=_lookup_dispatch_execution_mode(request, dispatch_id),
                    outcome_state=next_state,
                    summary=summary or f"Dispatch callback: {next_state}",
                )
                _update_request(request)

                # Log dispatch-level completion to tracker
                feature_id = request.get("feature_id")
                if feature_id:
                    _append_tracker_history(
                        feature_id,
                        "worklog",
                        (
                            f"Dispatch {dispatch_id} ({effective_provider}) "
                            f"completed with state={next_state}. "
                            f"Plan progress: {_compute_plan_status(request)}"
                        ),
                        governance_hash=request.get("governance_hash"),
                        coordination_request_id=request_id,
                        dispatch_id=dispatch_id,
                        provider=effective_provider,
                    )
        else:
            # --- Legacy single-dispatch callback (v0.2 compat) ---
            _append_state_transition(
                request,
                next_state,
                "Callback update received",
                extra={
                    "execution_id": execution_id,
                    "provider": effective_provider,
                } if (execution_id or effective_provider != "unknown") else None,
            )
            timeout_failure = next_state == "failed" and _is_timeout_failure("", "", summary)
            request = _append_dispatch_worklog(
                request,
                dispatch_id=dispatch_id or "primary",
                provider=effective_provider,
                execution_mode=_lookup_dispatch_execution_mode(request, dispatch_id),
                outcome_state=next_state,
                summary=summary or f"Terminal callback received: {next_state}",
            )
            request["result"] = _build_result_payload(
                request,
                state=next_state,
                summary=summary or f"Terminal callback received: {next_state}",
                execution_id=execution_id or None,
                provider=effective_provider,
                details=details,
                feed_updates=feed_updates,
                reason="timeout" if timeout_failure else None,
            )
            _release_dispatch_lock(request, "callback_terminal")
            request = _cleanup_dispatch_host(request, "callback_terminal")
            _update_request(request)
            _finalize_tracker_from_request(request)

        feed_item_ids = [
            str(item_id).strip()
            for item_id in ((feed_updates or {}).get("items_modified") or [])
            if str(item_id).strip()
        ]
        if not feed_item_ids:
            feed_item_ids = [str(item_id).strip() for item_id in (request.get("related_record_ids") or []) if str(item_id).strip()]
        if feed_item_ids:
            _publish_feed_push_updates(
                project_id=str(request.get("project_id") or ""),
                coordination_request_id=request_id,
                state=next_state,
                summary=summary or f"Dispatch callback: {next_state}",
                item_ids=feed_item_ids,
            )

        request.setdefault("mcp", {})
        request["mcp"]["last_callback"] = _mcp.coordination_request_callback(
            request_id=request_id,
            state=next_state,
            provider=effective_provider,
            execution_id=execution_id,
            details=details if isinstance(details, dict) else {},
        )
        _update_request(request)

        # --- Emit EventBridge observability event ---
        _emit_callback_event(request, normalized)

    except Exception as exc:
        logger.exception("callback update failed")
        return _error(500, f"Failed processing callback: {exc}")

    return _response(
        200,
        {
            "success": True,
            "request": _redact_request(request),
            "plan_status": _compute_plan_status(request),
        },
    )


def _handle_anthropic_batch_results_callback(event: Dict[str, Any], request_id: str) -> Dict[str, Any]:
    """Process Anthropic batch results and fan out per-dispatch callbacks."""
    request = _get_request(request_id)
    if not request:
        return _error(404, f"Request '{request_id}' not found")

    headers = event.get("headers") or {}
    token = (
        headers.get("x-coordination-callback-token")
        or headers.get("X-Coordination-Callback-Token")
        or ""
    )
    expected = str(request.get("callback_token") or "")
    if not expected or token != expected:
        return _error(401, "Invalid callback token")
    if _unix_now() > int(request.get("callback_token_expires_epoch") or 0):
        return _error(401, "Callback token expired")

    if request.get("state") not in {"dispatching", "running"}:
        return _error(409, f"Cannot process batch results for request in state '{request.get('state')}'")

    try:
        body = _json_body(event)
    except ValueError as exc:
        return _error(400, str(exc))

    batch_id = str(
        body.get("batch_id")
        or ((request.get("batch_context") or {}).get("batch_id") if isinstance(request.get("batch_context"), dict) else "")
        or ""
    ).strip()
    default_model = str(
        body.get("model")
        or ((request.get("provider_session") or {}).get("model") if isinstance(request.get("provider_session"), dict) else "")
        or DEFAULT_CLAUDE_AGENT_MODEL
    ).strip()

    raw_results = body.get("results")
    if isinstance(raw_results, list):
        result_items = [item for item in raw_results if isinstance(item, dict)]
    elif isinstance(body.get("results_jsonl"), str):
        try:
            result_items = _parse_anthropic_batch_results_jsonl(body.get("results_jsonl") or "")
        except ValueError as exc:
            return _error(400, str(exc))
    else:
        return _error(400, "Batch results payload requires 'results' (list) or 'results_jsonl' (string)")

    metrics: Dict[str, Any] = {
        "processed_count": 0,
        "succeeded_count": 0,
        "failed_count": 0,
        "cancelled_count": 0,
        "total_cost_usd": 0.0,
    }
    callback_results: List[Dict[str, Any]] = []
    failures: List[str] = []

    for index, item in enumerate(result_items, start=1):
        try:
            normalized = _normalize_anthropic_batch_result_item(
                item,
                default_model=default_model,
                batch_id=batch_id,
            )
        except Exception as exc:
            failures.append(f"line {index}: normalize failed: {exc}")
            continue

        dispatch_id = str(normalized.get("dispatch_id") or "").strip()
        if not dispatch_id:
            failures.append(f"line {index}: missing custom_id/dispatch_id")
            continue

        callback_event = {
            "headers": {"x-coordination-callback-token": token},
            "body": json.dumps(normalized),
        }
        callback_resp = _handle_callback(callback_event, request_id)
        status_code = int(callback_resp.get("statusCode") or 500)
        callback_body: Dict[str, Any] = {}
        raw_cb_body = callback_resp.get("body")
        if isinstance(raw_cb_body, str) and raw_cb_body.strip():
            try:
                parsed_cb_body = json.loads(raw_cb_body)
                if isinstance(parsed_cb_body, dict):
                    callback_body = parsed_cb_body
            except json.JSONDecodeError:
                callback_body = {}

        if status_code < 200 or status_code >= 300:
            failures.append(
                f"line {index} dispatch={dispatch_id}: callback failed ({status_code}) "
                f"{str(callback_body.get('error') or '')[:240]}".strip()
            )
            continue

        state = str(normalized.get("state") or "").strip().lower()
        metrics["processed_count"] += 1
        if state == "succeeded":
            metrics["succeeded_count"] += 1
        elif state == "cancelled":
            metrics["cancelled_count"] += 1
        else:
            metrics["failed_count"] += 1

        details = normalized.get("details") if isinstance(normalized.get("details"), dict) else {}
        usage = details.get("usage") if isinstance(details.get("usage"), dict) else {}
        if usage:
            cost_model = str(details.get("model") or default_model or DEFAULT_CLAUDE_AGENT_MODEL).strip()
            try:
                cost = _calculate_claude_cost(usage, cost_model)
                metrics["total_cost_usd"] += float(cost.get("total_cost_usd") or 0.0)
            except Exception:
                pass

        callback_results.append(
            {
                "dispatch_id": dispatch_id,
                "state": state,
                "execution_id": str(normalized.get("execution_id") or ""),
            }
        )

    metrics["total_cost_usd"] = round(float(metrics.get("total_cost_usd") or 0.0), 6)
    metrics["aggregate_state"] = _classify_batch_aggregate_state(metrics)
    metrics["batch_id"] = batch_id
    metrics["processed_at"] = _now_z()

    latest_request = _get_request(request_id) or request
    latest_request["updated_at"] = _now_z()
    latest_request["updated_epoch"] = _unix_now()
    batch_context = dict(latest_request.get("batch_context") or {})
    if batch_id:
        batch_context["batch_id"] = batch_id
    batch_context["results_metrics"] = metrics
    latest_request["batch_context"] = batch_context
    _update_request(latest_request)

    return _response(
        200,
        {
            "success": len(failures) == 0,
            "processed": metrics["processed_count"],
            "results": callback_results,
            "failures": failures,
            "batch_metrics": metrics,
            "request": _redact_request(latest_request),
            "plan_status": _compute_plan_status(latest_request),
        },
    )


def _handle_eventbridge_callback(event: Dict[str, Any]) -> Dict[str, Any]:
    """Process an EventBridge-delivered callback event.

    AWS-native providers (Step Functions, Lambda, CodeBuild) can deliver
    completion events via EventBridge with detail-type 'coordination.callback'.
    This handler extracts the request_id from the event detail and processes
    it through the standard callback pipeline.
    """
    detail = event.get("detail") or {}
    request_id = str(detail.get("request_id") or "").strip()
    if not request_id:
        logger.warning("EventBridge callback missing request_id in detail")
        return _error(400, "EventBridge callback missing 'request_id' in detail")

    request = _get_request(request_id)
    if not request:
        logger.warning("EventBridge callback for unknown request: %s", request_id)
        return _error(404, f"Request '{request_id}' not found")

    # Validate callback token from detail payload
    token = str(detail.get("callback_token") or "")
    expected = str(request.get("callback_token") or "")
    if not expected or token != expected:
        return _error(401, "Invalid callback token in EventBridge event")

    if _unix_now() > int(request.get("callback_token_expires_epoch") or 0):
        return _error(401, "Callback token expired")

    if request.get("state") not in {"dispatching", "running"}:
        return _error(409, f"Cannot callback request in state '{request.get('state')}'")

    # Normalize as aws_native provider
    normalized = _normalize_aws_native_callback(detail)

    next_state = str(normalized.get("state") or "").strip().lower()
    if next_state not in _VALID_TERMINAL_STATES:
        return _error(400, f"Invalid terminal state from EventBridge event: {next_state}")

    dispatch_id = str(normalized.get("dispatch_id") or "").strip()
    summary = str(normalized.get("summary") or "")[:2000]
    execution_id = str(normalized.get("execution_id") or "")
    details = normalized.get("details") or {}

    try:
        if dispatch_id:
            _update_dispatch_outcome(
                request=request,
                dispatch_id=dispatch_id,
                state=next_state,
                summary=summary,
                execution_id=execution_id,
                provider="aws_native",
                details=details,
            )
            plan_terminal = _evaluate_plan_terminal_state(request)
            if plan_terminal:
                _append_state_transition(request, plan_terminal, f"EventBridge plan terminal: {plan_terminal}")
                timeout_failure = plan_terminal == "failed" and _is_timeout_failure("", "", summary)
                request = _append_dispatch_worklog(
                    request,
                    dispatch_id=dispatch_id,
                    provider="aws_native",
                    execution_mode=_lookup_dispatch_execution_mode(request, dispatch_id),
                    outcome_state=next_state,
                    summary=summary or f"EventBridge callback: {next_state}",
                )
                request["result"] = _build_result_payload(
                    request,
                    state=plan_terminal,
                    summary=summary,
                    execution_id=execution_id or None,
                    provider="aws_native",
                    details=details,
                    reason="timeout" if timeout_failure else None,
                )
                _release_dispatch_lock(request, "eventbridge_terminal")
                request = _cleanup_dispatch_host(request, "eventbridge_terminal")
                _update_request(request)
                _finalize_tracker_from_request(request)
            else:
                request["updated_at"] = _now_z()
                request["updated_epoch"] = _unix_now()
                request = _append_dispatch_worklog(
                    request,
                    dispatch_id=dispatch_id,
                    provider="aws_native",
                    execution_mode=_lookup_dispatch_execution_mode(request, dispatch_id),
                    outcome_state=next_state,
                    summary=summary or f"EventBridge callback: {next_state}",
                )
                _update_request(request)
        else:
            _append_state_transition(request, next_state, "EventBridge callback received")
            timeout_failure = next_state == "failed" and _is_timeout_failure("", "", summary)
            request = _append_dispatch_worklog(
                request,
                dispatch_id=dispatch_id or "primary",
                provider="aws_native",
                execution_mode=_lookup_dispatch_execution_mode(request, dispatch_id),
                outcome_state=next_state,
                summary=summary or f"EventBridge callback: {next_state}",
            )
            request["result"] = _build_result_payload(
                request,
                state=next_state,
                summary=summary or f"EventBridge callback: {next_state}",
                execution_id=execution_id or None,
                provider="aws_native",
                details=details,
                reason="timeout" if timeout_failure else None,
            )
            _release_dispatch_lock(request, "eventbridge_terminal")
            request = _cleanup_dispatch_host(request, "eventbridge_terminal")
            _update_request(request)
            _finalize_tracker_from_request(request)

        feed_item_ids = [
            str(item_id).strip()
            for item_id in ((feed_updates or {}).get("items_modified") or [])
            if str(item_id).strip()
        ]
        if not feed_item_ids:
            feed_item_ids = [str(item_id).strip() for item_id in (request.get("related_record_ids") or []) if str(item_id).strip()]
        if feed_item_ids:
            _publish_feed_push_updates(
                project_id=str(request.get("project_id") or ""),
                coordination_request_id=request_id,
                state=next_state,
                summary=summary or f"EventBridge callback: {next_state}",
                item_ids=feed_item_ids,
            )

        _emit_callback_event(request, normalized)
    except Exception as exc:
        logger.exception("EventBridge callback processing failed")
        return _error(500, f"Failed processing EventBridge callback: {exc}")

    return _response(200, {"success": True, "request": _redact_request(request), "plan_status": _compute_plan_status(request)})


def _handle_sqs_callback(event: Dict[str, Any]) -> Dict[str, Any]:
    """Process SQS-delivered callback messages.

    For async processing where webhook is not suitable. Each SQS record
    contains a JSON body with the standard callback payload plus request_id
    and callback_token.
    """
    records = event.get("Records") or []
    results: List[Dict[str, Any]] = []
    failures: List[str] = []

    for record in records:
        message_id = record.get("messageId", "unknown")
        try:
            body_raw = record.get("body") or "{}"
            body = json.loads(body_raw) if isinstance(body_raw, str) else body_raw

            request_id = str(body.get("request_id") or "").strip()
            if not request_id:
                failures.append(f"{message_id}: missing request_id")
                continue

            request = _get_request(request_id)
            if not request:
                failures.append(f"{message_id}: request {request_id} not found")
                continue

            token = str(body.get("callback_token") or "")
            expected = str(request.get("callback_token") or "")
            if not expected or token != expected:
                failures.append(f"{message_id}: invalid callback token")
                continue

            if _unix_now() > int(request.get("callback_token_expires_epoch") or 0):
                failures.append(f"{message_id}: callback token expired")
                continue

            if request.get("state") not in {"dispatching", "running"}:
                failures.append(f"{message_id}: invalid state {request.get('state')}")
                continue

            provider = str(body.get("provider") or "aws_native").strip().lower()
            normalized = _normalize_callback_body(body, provider)

            next_state = str(normalized.get("state") or "").strip().lower()
            if next_state not in _VALID_TERMINAL_STATES:
                failures.append(f"{message_id}: invalid terminal state {next_state}")
                continue

            dispatch_id = str(normalized.get("dispatch_id") or "").strip()
            summary = str(normalized.get("summary") or "")[:2000]
            execution_id = str(normalized.get("execution_id") or "")
            details = normalized.get("details") or {}
            feed_updates = normalized.get("feed_updates") or {}

            if dispatch_id:
                _update_dispatch_outcome(
                    request=request,
                    dispatch_id=dispatch_id,
                    state=next_state,
                    summary=summary,
                    execution_id=execution_id,
                    provider=provider,
                    details=details,
                )
                plan_terminal = _evaluate_plan_terminal_state(request)
                if plan_terminal:
                    _append_state_transition(request, plan_terminal, f"SQS plan terminal: {plan_terminal}")
                    timeout_failure = plan_terminal == "failed" and _is_timeout_failure("", "", summary)
                    request = _append_dispatch_worklog(
                        request,
                        dispatch_id=dispatch_id,
                        provider=provider,
                        execution_mode=_lookup_dispatch_execution_mode(request, dispatch_id),
                        outcome_state=next_state,
                        summary=summary or f"SQS callback: {next_state}",
                    )
                    request["result"] = _build_result_payload(
                        request,
                        state=plan_terminal,
                        summary=summary,
                        execution_id=execution_id or None,
                        provider=provider,
                        details=details,
                        reason="timeout" if timeout_failure else None,
                    )
                    _release_dispatch_lock(request, "sqs_terminal")
                    request = _cleanup_dispatch_host(request, "sqs_terminal")
                    _update_request(request)
                    _finalize_tracker_from_request(request)
                else:
                    request["updated_at"] = _now_z()
                    request["updated_epoch"] = _unix_now()
                    request = _append_dispatch_worklog(
                        request,
                        dispatch_id=dispatch_id,
                        provider=provider,
                        execution_mode=_lookup_dispatch_execution_mode(request, dispatch_id),
                        outcome_state=next_state,
                        summary=summary or f"SQS callback: {next_state}",
                    )
                    _update_request(request)
            else:
                _append_state_transition(request, next_state, "SQS callback received")
                timeout_failure = next_state == "failed" and _is_timeout_failure("", "", summary)
                request = _append_dispatch_worklog(
                    request,
                    dispatch_id=dispatch_id or "primary",
                    provider=provider,
                    execution_mode=_lookup_dispatch_execution_mode(request, dispatch_id),
                    outcome_state=next_state,
                    summary=summary or f"SQS callback: {next_state}",
                )
                request["result"] = _build_result_payload(
                    request,
                    state=next_state,
                    summary=summary or f"SQS callback: {next_state}",
                    execution_id=execution_id or None,
                    provider=provider,
                    details=details,
                    reason="timeout" if timeout_failure else None,
                )
                _release_dispatch_lock(request, "sqs_terminal")
                request = _cleanup_dispatch_host(request, "sqs_terminal")
                _update_request(request)
                _finalize_tracker_from_request(request)

            feed_item_ids = [
                str(item_id).strip()
                for item_id in ((feed_updates or {}).get("items_modified") or [])
                if str(item_id).strip()
            ]
            if not feed_item_ids:
                feed_item_ids = [
                    str(item_id).strip()
                    for item_id in (request.get("related_record_ids") or [])
                    if str(item_id).strip()
                ]
            if feed_item_ids:
                _publish_feed_push_updates(
                    project_id=str(request.get("project_id") or ""),
                    coordination_request_id=request_id,
                    state=next_state,
                    summary=summary or f"SQS callback: {next_state}",
                    item_ids=feed_item_ids,
                )

            _emit_callback_event(request, normalized)
            results.append({"message_id": message_id, "request_id": request_id, "state": next_state})

        except Exception as exc:
            logger.exception("SQS callback failed for message %s", message_id)
            failures.append(f"{message_id}: {exc}")

    return _response(
        200,
        {
            "success": len(failures) == 0,
            "processed": len(results),
            "results": results,
            "failures": failures,
        },
    )


# ---------------------------------------------------------------------------
# Phase 2b: Governance, Projects (read-only), and Health HTTP handlers
# ---------------------------------------------------------------------------


def _handle_governance_hash() -> Dict[str, Any]:
    """GET /api/v1/governance/hash — compute and return governance hash."""
    try:
        h = _compute_governance_hash_local()
        return _response(200, {"governance_hash": h, "computed_at": _now_z()})
    except Exception as exc:
        logger.exception("governance hash computation failed")
        return _error(500, f"Failed to compute governance hash: {exc}")


_S3_METADATA_TRANSLITERATIONS = {
    "\u00a7": "section ",   # § — by far the most common offender in a §13 summary
    "\u2014": "-",          # em dash
    "\u2013": "-",          # en dash
    "\u2018": "'",
    "\u2019": "'",
    "\u201c": '"',
    "\u201d": '"',
    "\u2026": "...",
    "\u00a0": " ",          # non-breaking space
    "\u2192": "->",
}


def _s3_metadata_safe(value: str, limit: int = 256) -> str:
    """Render a caller-supplied string safe for an S3 object-metadata value (ENC-ISS-800).

    S3 object metadata is ASCII-only and rejects control characters, so passing a
    change_summary straight through makes a perfectly valid governance write fail
    botocore validation and abort as an opaque HTTP 500 — a §13 summary naturally
    contains "§". This transliterates the common typographic offenders, drops any
    remaining non-ASCII, collapses whitespace (newlines are not legal in a metadata
    value), and only then truncates.

    Truncating after the ASCII reduction is what makes the length limit byte-safe:
    the result is pure ASCII, so `[:limit]` can never split a multi-byte sequence.
    The caller's original string is never mutated — it is preserved verbatim
    everywhere it is stored outside S3 metadata (worklogs, responses, DDB).
    """
    if not value:
        return ""
    text = str(value)
    for bad, good in _S3_METADATA_TRANSLITERATIONS.items():
        text = text.replace(bad, good)
    # Drop anything still outside printable ASCII, including control chars and newlines.
    text = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def _governance_uri_from_file_name(file_name: str) -> Optional[str]:
    fn = str(file_name or "").strip()
    if fn == "agents.md":
        return "governance://agents.md"
    if fn.startswith("agents/"):
        return f"governance://{fn}"
    if fn == "governance_data_dictionary.json":
        return "governance://governance_data_dictionary.json"
    return None


def _load_governance_dictionary_fallback() -> Dict[str, Any]:
    path = pathlib.Path(__file__).with_name("governance_data_dictionary.json")
    with path.open("r", encoding="utf-8") as f:
        payload = json.load(f)
    if not isinstance(payload, dict):
        raise ValueError("Fallback governance dictionary must be a JSON object")
    return payload


def _load_governance_dictionary() -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Load the governance dictionary from the bundled repo file.

    ENC-TSK-K34 (ENC-ISS-477 resolution, DOC-F234A4E11DFD Option E): the
    dictionary is a deploy-coupled contract artifact, not a live
    governance-intent surface. ENC-TSK-K31 found the DynamoDB mirror had
    never once been used as a live, independently-authored hot-patch target
    -- every write only ever caught DynamoDB up to a prior git/S3 change --
    and it eventually outgrew DynamoDB's 400KB item cap entirely. The DDB
    scan branch is retired; the bundled file is now the sole and always-
    authoritative source. check_governance_dictionary_sync.py remains the
    deploy-coupling enforcement (repo -> bundle -> deploy).
    """
    dictionary = _load_governance_dictionary_fallback()
    return dictionary, {
        "source": "bundled",
        "version": str(dictionary.get("version") or ""),
        "updated_at": str(dictionary.get("updated_at") or ""),
    }


def _handle_governance_dictionary(event: Dict[str, Any]) -> Dict[str, Any]:
    """GET /api/v1/governance/dictionary — dictionary lookup by entity/field/value."""
    qs = event.get("queryStringParameters") or {}
    entity = str(qs.get("entity") or "").strip()
    field = str(qs.get("field") or "").strip()
    value = qs.get("value")
    include_all = str(qs.get("include_all") or "").strip().lower() in {"1", "true", "yes"}

    dictionary, source_meta = _load_governance_dictionary()
    entities = dictionary.get("entities")
    if not isinstance(entities, dict):
        return _error(
            500,
            "Governance dictionary payload missing 'entities' object.",
            code="INTERNAL_ERROR",
            source=source_meta.get("source"),
        )

    if not entity:
        entity_index = {}
        for key, definition in entities.items():
            fields = definition.get("fields", {}) if isinstance(definition, dict) else {}
            entity_index[key] = {
                "field_count": len(fields) if isinstance(fields, dict) else 0,
                "description": str((definition or {}).get("description") or ""),
            }
        payload: Dict[str, Any] = {
            "source": source_meta,
            "dictionary_version": dictionary.get("version"),
            "updated_at": dictionary.get("updated_at"),
            "entities": entity_index,
            "count": len(entity_index),
        }
        if include_all:
            payload["dictionary"] = dictionary
        return _response(200, payload)

    entity_def = entities.get(entity)
    if not isinstance(entity_def, dict):
        return _error(
            404,
            f"Unknown dictionary entity '{entity}'.",
            code="NOT_FOUND",
            entity=entity,
            valid_entities=sorted(entities.keys()),
        )

    fields = entity_def.get("fields")
    if not isinstance(fields, dict):
        return _error(
            500,
            f"Entity '{entity}' has invalid fields payload.",
            code="INTERNAL_ERROR",
            entity=entity,
        )

    if not field:
        return _response(
            200,
            {
                "source": source_meta,
                "dictionary_version": dictionary.get("version"),
                "entity": entity,
                "definition": entity_def,
            },
        )

    field_def = fields.get(field)
    if not isinstance(field_def, dict):
        return _error(
            404,
            f"Unknown field '{field}' for entity '{entity}'.",
            code="NOT_FOUND",
            entity=entity,
            field=field,
            valid_fields=sorted(fields.keys()),
        )

    result: Dict[str, Any] = {
        "source": source_meta,
        "dictionary_version": dictionary.get("version"),
        "entity": entity,
        "field": field,
        "definition": field_def,
    }

    if value is not None:
        allowed_values = field_def.get("enum")
        validation_result: Dict[str, Any] = {
            "input_value": value,
            "valid": True,
            "reason": "accepted",
        }
        if isinstance(allowed_values, list) and allowed_values:
            normalized_allowed = [str(v) for v in allowed_values]
            is_valid = str(value) in normalized_allowed
            validation_result = {
                "input_value": value,
                "valid": is_valid,
                "reason": "enum_mismatch" if not is_valid else "accepted",
                "allowed_values": normalized_allowed,
            }
        result["validation"] = validation_result

    return _response(200, result)


# ENC-TSK-M66: universal record fields predate the governed per-type field
# dictionary and are enforced by tracker_mutation for every record type
# regardless of entity.fields declarations (record has no title -> 400 in
# _handle_create_record). This is the one contract fact NOT derivable from
# an entities["tracker.<type>"].fields scan, so it is named explicitly here
# rather than silently baked into a per-type table.
_CREATION_RULES_UNIVERSAL_REQUIRED_FIELDS = ("title",)


def _handle_tracker_creation_rules(event: Dict[str, Any]) -> Dict[str, Any]:
    """GET /api/v1/tracker/creation_rules — type-keyed pre-creation contract surface (ENC-TSK-M66).

    Derives the required-fields, valid-initial-status, and attachment contract
    for a tracker record_type entirely from governance_data_dictionary.json
    (entities["tracker.<type>"] and entities["tracker.<type>.composition"]),
    with no record_id / no hardcoded per-type contract table. Required fields
    beyond the universal 'title' are discovered by scanning each type's field
    definitions for constraints that make the field non-optional at create
    time (constraints.min_items >= 1 or constraints.min_length >= 1), which
    matches the acceptance_criteria / user_story / evidence gates enforced in
    tracker_mutation's _handle_create_record.
    """
    qs = event.get("queryStringParameters") or {}
    record_type = str(qs.get("record_type") or "").strip().lower()
    parent_type = str(qs.get("parent_type") or "").strip().lower() or None

    if not record_type:
        return _error(400, "Query parameter 'record_type' is required.", code="VALIDATION_ERROR")

    dictionary, source_meta = _load_governance_dictionary()
    entities = dictionary.get("entities")
    if not isinstance(entities, dict):
        return _error(500, "Governance dictionary payload missing 'entities' object.", code="INTERNAL_ERROR")

    entity_key = f"tracker.{record_type}"
    entity_def = entities.get(entity_key)
    if not isinstance(entity_def, dict):
        valid_types = sorted(
            k.split(".", 1)[1]
            for k in entities
            if k.startswith("tracker.") and "." not in k.split(".", 1)[1]
            and isinstance(entities[k], dict) and "fields" in entities[k]
        )
        return _error(
            404,
            f"Unknown tracker record_type '{record_type}'.",
            code="NOT_FOUND",
            valid_record_types=valid_types,
        )

    fields = entity_def.get("fields") if isinstance(entity_def.get("fields"), dict) else {}

    status_def = fields.get("status") if isinstance(fields.get("status"), dict) else {}
    status_enum = status_def.get("enum") if isinstance(status_def.get("enum"), list) else []
    valid_initial_status = status_enum[0] if status_enum else None

    required_fields = list(_CREATION_RULES_UNIVERSAL_REQUIRED_FIELDS)
    required_field_detail: Dict[str, Any] = {
        f: {"reason": "universal base record field (enforced for all record types)"}
        for f in required_fields
    }
    for field_name, field_def in fields.items():
        if not isinstance(field_def, dict):
            continue
        constraints = field_def.get("constraints")
        if not isinstance(constraints, dict):
            continue
        min_items = constraints.get("min_items")
        min_length = constraints.get("min_length")
        if (isinstance(min_items, (int, float)) and min_items >= 1) or (
            isinstance(min_length, (int, float)) and min_length >= 1
        ):
            required_fields.append(field_name)
            required_field_detail[field_name] = {
                "reason": f"governance dictionary {entity_key}.fields.{field_name}.constraints requires a non-empty value",
                "constraints": constraints,
            }

    # Attachment contract: what THIS type composes (its own <type>.composition
    # entry, e.g. plan/feature), and — when parent_type is supplied — how this
    # type attaches under that parent (parent's <type>.composition entry).
    attachment_contract: Dict[str, Any] = {}
    own_composition = entities.get(f"{entity_key}.composition")
    if isinstance(own_composition, dict):
        attachment_contract["composes"] = own_composition.get("fields", own_composition)

    if parent_type:
        parent_key = f"tracker.{parent_type}.composition"
        parent_composition = entities.get(parent_key)
        if not isinstance(parent_composition, dict):
            attachment_contract["as_child_of"] = {
                "parent_type": parent_type,
                "valid": False,
                "reason": f"No composition contract found for parent_type '{parent_type}' ({parent_key} not in governance dictionary).",
            }
        else:
            parent_fields = parent_composition.get("fields", {}) if isinstance(parent_composition.get("fields"), dict) else {}
            child_types_def = parent_fields.get("child_record_types", {}) if isinstance(parent_fields.get("child_record_types"), dict) else {}
            allowed_children = child_types_def.get("enum") if isinstance(child_types_def.get("enum"), list) else []
            attachment_contract["as_child_of"] = {
                "parent_type": parent_type,
                "valid": record_type in allowed_children,
                "allowed_child_record_types": allowed_children,
                "attachment_mechanism": parent_fields.get("attachment_mechanism"),
                "cardinality": parent_fields.get("cardinality"),
            }

    return _response(
        200,
        {
            "source": source_meta,
            "dictionary_version": dictionary.get("version"),
            "record_type": record_type,
            "parent_type": parent_type,
            "valid_initial_status": valid_initial_status,
            "status_enum": status_enum,
            "required_fields": required_fields,
            "required_field_detail": required_field_detail,
            "attachment_contract": attachment_contract,
        },
    )


def _trigger_governance_recompute_push(s3_key: str) -> None:
    """Fire-and-forget nudge so the bundle-root hash converges now, not in an hour.

    ENC-TSK-Q26 / ENC-ISS-799. The prod bucket's governance/live/ ObjectCreated
    notification relays through a cross-region SNS topic whose only subscriber is the
    GAMMA recompute function, so the prod devops-recompute-governance has no event
    trigger at all - its sole trigger is the hourly devops-recompute-governance-backstop
    rule. That left the canonical governance-version record lagging a governance write by
    up to 60 minutes and made the "backstop" load-bearing.

    The payload deliberately mirrors the synthetic S3-shaped Input that the backstop rule
    already supplies, so the recompute's own _extract_s3_record contract is unchanged.
    Failures are warnings only: the backstop remains the authoritative fallback, exactly
    as the on-demand sync backs up _trigger_governance_doc_sync_push.
    """
    fn_name = RECOMPUTE_GOVERNANCE_LAMBDA_NAME
    if not fn_name:
        logger.info(
            "[GOVERNANCE] RECOMPUTE_GOVERNANCE_LAMBDA_NAME unset; relying on the hourly "
            "backstop for the bundle-root recompute after %s", s3_key,
        )
        return
    payload = json.dumps({
        "Records": [{
            "eventSource": "aws:governance-update-push",
            "s3": {"object": {"key": s3_key, "sequencer": "", "versionId": ""}},
        }]
    }).encode("utf-8")
    try:
        _get_lambda_client().invoke(
            FunctionName=fn_name,
            InvocationType="Event",
            Payload=payload,
        )
        logger.info("[GOVERNANCE] recompute nudge triggered: %s -> %s", s3_key, fn_name)
    except Exception as exc:  # noqa: BLE001 - best-effort; backstop is the fallback
        logger.warning(
            "[GOVERNANCE] recompute nudge failed for %s (%s); hourly backstop still applies: %s",
            s3_key, fn_name, exc,
        )


def _trigger_governance_doc_sync_push(file_name: str, content_hash: str) -> None:
    """Fire-and-forget Lambda invocation to push-sync a governance file to the document store.

    Called after a successful governance_update S3 write (ENC-TSK-729). Invokes
    devops-document-api asynchronously (InvocationType=Event) so the PWA document
    store reflects new governance content within seconds, without waiting for an
    on-demand read request.

    Failures are logged as warnings only — the existing on-demand sync
    (_sync_governance_documents in document_api) remains the authoritative fallback.
    The <=3-minute SLA is met either by this push (typical <5s) or the fallback.
    """
    fn_name = DOCUMENT_API_LAMBDA_NAME
    if not fn_name:
        logger.warning(
            "[GOVERNANCE] DOCUMENT_API_LAMBDA_NAME not set; skipping push-on-write sync for %s",
            file_name,
        )
        return
    payload = json.dumps({
        "_governance_sync_push": True,
        "file_name": file_name,
        "content_hash": content_hash,
    }).encode("utf-8")
    try:
        _get_lambda_client().invoke(
            FunctionName=fn_name,
            InvocationType="Event",  # async fire-and-forget; returns 202 immediately
            Payload=payload,
        )
        logger.info(
            "[GOVERNANCE] push-on-write sync triggered: file=%s -> %s (hash prefix: %s)",
            file_name, fn_name, content_hash[:12],
        )
    except Exception as exc:
        logger.warning(
            "[GOVERNANCE] push-on-write sync invoke failed for %s (non-blocking): %s. "
            "On-demand sync via document_api search will serve as fallback.",
            file_name, exc,
        )


# ---------------------------------------------------------------------------
# ADE Component C: Cursor Cloud Agents completion webhook
#   Route: POST /api/v1/cursor/webhook
#   Pure logic lives in cursor_webhook.py; this section only wires the real
#   side-effecting dependencies (document create, issue create, governance hash)
#   and delegates to cursor_webhook.handle().
# ---------------------------------------------------------------------------

_CURSOR_WEBHOOK_MODULE = None


def _load_cursor_webhook_module():
    """Load the cursor_webhook sibling module (mirrors _load_mcp_server_module).

    Tries a normal import first (Lambda packages siblings flat), then falls back
    to a file-path spec load so the monolith works regardless of sys.path.
    """
    global _CURSOR_WEBHOOK_MODULE
    if _CURSOR_WEBHOOK_MODULE is not None:
        return _CURSOR_WEBHOOK_MODULE

    try:
        import cursor_webhook as _cw  # type: ignore

        _CURSOR_WEBHOOK_MODULE = _cw
        return _CURSOR_WEBHOOK_MODULE
    except ModuleNotFoundError:
        pass

    module_path = pathlib.Path(__file__).with_name("cursor_webhook.py")
    spec = importlib.util.spec_from_file_location("coordination_cursor_webhook", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load cursor_webhook module from {module_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    _CURSOR_WEBHOOK_MODULE = module
    return _CURSOR_WEBHOOK_MODULE


def _cursor_create_document_via_api(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Create a document via the SAME internal mechanism existing code uses.

    Invokes the document API Lambda (DOCUMENT_API_LAMBDA_NAME) synchronously with
    a synthetic API Gateway v2 event, authenticating service-to-service via the
    X-Coordination-Internal-Key header (same key the MCP/document tier uses).
    Returns the parsed response body, which contains the server-assigned
    'document_id' (IDs are never predicted — read from the response).
    """
    fn_name = DOCUMENT_API_LAMBDA_NAME
    if not fn_name:
        raise RuntimeError("DOCUMENT_API_LAMBDA_NAME not configured")

    body = {
        "project_id": GOVERNANCE_PROJECT_ID,
        **payload,
    }
    headers = {"Content-Type": "application/json"}
    internal_key = (COORDINATION_INTERNAL_API_KEY or "").strip()
    if internal_key:
        headers["X-Coordination-Internal-Key"] = internal_key

    invoke_event = {
        "version": "2.0",
        "routeKey": "PUT /api/v1/documents",
        "rawPath": "/api/v1/documents",
        "requestContext": {"http": {"method": "PUT", "path": "/api/v1/documents"}},
        "httpMethod": "PUT",
        "headers": headers,
        "isBase64Encoded": False,
        "body": json.dumps(body),
    }

    resp = _get_lambda_client().invoke(
        FunctionName=fn_name,
        InvocationType="RequestResponse",
        Payload=json.dumps(invoke_event).encode("utf-8"),
    )
    raw = resp.get("Payload")
    payload_text = raw.read().decode("utf-8") if raw is not None else ""
    envelope = json.loads(payload_text) if payload_text else {}
    if resp.get("FunctionError"):
        raise RuntimeError(f"document API invoke error: {envelope}")

    status_code = int(envelope.get("statusCode") or 0)
    inner_raw = envelope.get("body")
    inner: Dict[str, Any] = {}
    if isinstance(inner_raw, str) and inner_raw:
        try:
            inner = json.loads(inner_raw)
        except json.JSONDecodeError:
            inner = {}
    elif isinstance(inner_raw, dict):
        inner = inner_raw

    if status_code not in (200, 201) or not inner.get("document_id"):
        raise RuntimeError(
            f"document API returned status={status_code} body={inner or inner_raw}"
        )
    return inner


def _invoke_document_api(
    method: str, document_id: str, body: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """GET/PATCH a single document via the SAME internal Lambda-invoke mechanism as
    _cursor_create_document_via_api, generalized past PUT. Used by the ENC-TSK-J46
    lesson-candidate approve/reject handlers to read and update the candidate
    document without direct DynamoDB/S3 access to the document store.
    """
    fn_name = DOCUMENT_API_LAMBDA_NAME
    if not fn_name:
        raise RuntimeError("DOCUMENT_API_LAMBDA_NAME not configured")

    path = f"/api/v1/documents/{document_id}"
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    internal_key = (COORDINATION_INTERNAL_API_KEY or "").strip()
    if internal_key:
        headers["X-Coordination-Internal-Key"] = internal_key

    invoke_event = {
        "version": "2.0",
        "routeKey": f"{method.upper()} {path}",
        "rawPath": path,
        "requestContext": {"http": {"method": method.upper(), "path": path}},
        "httpMethod": method.upper(),
        "headers": headers,
        "isBase64Encoded": False,
        "body": json.dumps(body) if body is not None else None,
    }

    resp = _get_lambda_client().invoke(
        FunctionName=fn_name,
        InvocationType="RequestResponse",
        Payload=json.dumps(invoke_event).encode("utf-8"),
    )
    raw = resp.get("Payload")
    payload_text = raw.read().decode("utf-8") if raw is not None else ""
    envelope = json.loads(payload_text) if payload_text else {}
    if resp.get("FunctionError"):
        raise RuntimeError(f"document API invoke error: {envelope}")

    status_code = int(envelope.get("statusCode") or 0)
    inner_raw = envelope.get("body")
    inner: Dict[str, Any] = {}
    if isinstance(inner_raw, str) and inner_raw:
        try:
            inner = json.loads(inner_raw)
        except json.JSONDecodeError:
            inner = {}
    elif isinstance(inner_raw, dict):
        inner = inner_raw
    inner["_status_code"] = status_code
    return inner


def _cursor_create_issue(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Create a tracker issue via the SAME internal mechanism existing handlers use.

    Mirrors _decompose_and_create_tracker_artifacts: resolves project prefix and
    calls _create_tracker_record_auto(record_type='issue'). The server assigns
    the record id (returned). The spec's 'technical_notes' content is folded into
    the issue description because _create_tracker_record_auto persists a
    'description' (not a separate technical_notes attribute).
    """
    project_id = GOVERNANCE_PROJECT_ID
    meta = _load_project_meta(project_id)
    governance_hash = str(payload.get("governance_hash") or "")

    hypothesis = str(payload.get("hypothesis") or "")
    technical_notes = str(payload.get("technical_notes") or "")
    description_parts = [hypothesis]
    if technical_notes:
        description_parts.append(f"Technical notes: {technical_notes}")
    description = "\n\n".join(p for p in description_parts if p) or "Auto-filed by Enceladus Cursor webhook handler."

    record_id = _create_tracker_record_auto(
        project_id=project_id,
        prefix=meta.prefix,
        record_type="issue",
        title=str(payload.get("title") or "")[:MAX_TITLE_LENGTH],
        description=description,
        priority=str(payload.get("priority") or "P2"),
        assigned_to="AGENT-003",
        severity="high",
        hypothesis=hypothesis,
        governance_hash=governance_hash,
    )
    return {"record_id": record_id}


def _handle_cursor_webhook(event: Dict[str, Any]) -> Dict[str, Any]:
    """POST /api/v1/cursor/webhook — ADE Component C entry point.

    Reads the RAW body (decoding base64 if API Gateway encoded it) inside
    cursor_webhook.handle so the HMAC is computed over the exact signed bytes.
    Always returns 200 on a valid-signature request even if an internal create
    fails (Cursor retries non-2xx); 401 on bad signature, 400 on bad body.
    """
    module = _load_cursor_webhook_module()
    deps = module.CursorWebhookDeps(
        create_document=_cursor_create_document_via_api,
        create_issue=_cursor_create_issue,
        resolve_governance_hash=_compute_governance_hash_local,
    )
    status_code, body = module.handle(event, None, deps, secret=CURSOR_WEBHOOK_SECRET)
    return _response(status_code, body)


def _handle_governance_get(event: Dict[str, Any]) -> Dict[str, Any]:
    """GET /api/v1/governance/{file_name} — read governance file content from S3 (ENC-FTR-040)."""
    path = event.get("rawPath") or event.get("path") or ""
    m = re.fullmatch(r"/api/v1/governance/(.+)", path)
    if not m:
        return _error(400, "file_name is required in path")
    file_name = urllib.parse.unquote(m.group(1)).strip()

    # Reject reserved sub-paths that have dedicated handlers
    if file_name in ("hash", "dictionary"):
        return _error(400, f"'{file_name}' is a reserved governance route, not a file name")

    uri = _governance_uri_from_file_name(file_name)
    if not uri:
        return _error(
            400,
            f"file_name '{file_name}' does not map to a valid governance:// URI. "
            "Must be 'agents.md', 'governance_data_dictionary.json', or start with 'agents/'.",
        )

    live_key = f"{S3_GOVERNANCE_PREFIX.rstrip('/')}/{file_name}"
    s3 = _get_s3()  # raw: kept for the NoSuchKey exception class
    try:
        resp = _governance_store(s3).get_object(live_key)  # DVP-TSK-B40: the B22 store; reads stay legacy until the flip
        raw = resp["Body"].read()
        return _response(200, {
            "success": True,
            "uri": uri,
            "file_name": file_name,
            "content": raw.decode("utf-8"),
            # ENC-ISS-976: the if_match value of a later update that starts from this content.
            "content_hash": hashlib.sha256(raw).hexdigest(),
        })
    except s3.exceptions.NoSuchKey:
        return _error(404, f"Governance file not found: {uri}")
    except ClientError as exc:
        code = (exc.response or {}).get("Error", {}).get("Code", "")
        if code == "NoSuchKey":
            return _error(404, f"Governance file not found: {uri}")
        logger.exception("Failed to read governance file from S3")
        return _error(500, f"Failed to read governance file from S3 ({code}): {exc}")
    except Exception as exc:
        logger.exception("Failed to read governance file from S3")
        return _error(500, f"Failed to read governance file: {exc}")


def _handle_governance_update(event: Dict[str, Any]) -> Dict[str, Any]:
    """PUT /api/v1/governance/{file_name} — update governance file with archival.

    ENC-ISS-976: the body replaces the whole file, so an update of an existing file must carry
    if_match, the SHA256 of the live content it was edited from (content_hash on the read route).
    A missing one is refused 428 and a stale one 412, before anything is archived or written.
    """
    try:
        body = json.loads(event.get("body") or "{}")
    except (json.JSONDecodeError, TypeError):
        return _error(400, "Invalid JSON body")

    # Accept file_name from body (preferred) or extract from URL path as fallback.
    path = event.get("rawPath") or event.get("path") or ""
    url_file_name = ""
    m = re.fullmatch(r"/api/v1/governance/(.+)", path)
    if m:
        url_file_name = urllib.parse.unquote(m.group(1))
    file_name = str(body.get("file_name") or url_file_name or "").strip()
    content = str(body.get("content") or "")
    change_summary = str(body.get("change_summary") or "").strip()
    governance_hash = str(body.get("governance_hash") or "").strip()
    if_match = str(body.get("if_match") or "").strip().strip('"').lower()

    if not file_name:
        return _error(400, "file_name is required")
    if not content:
        return _error(400, "content is required")
    if not change_summary:
        return _error(400, "change_summary is required")
    if not governance_hash:
        return _error(400, "governance_hash is required")

    uri = _governance_uri_from_file_name(file_name)
    if not uri:
        return _error(400, f"file_name '{file_name}' does not map to a valid governance:// URI. Must be 'agents.md' or start with 'agents/'.")

    live_key = f"{S3_GOVERNANCE_PREFIX.rstrip('/')}/{file_name}"
    s3 = _get_s3()  # raw: kept for the NoSuchKey exception class
    store = _governance_store(s3)  # DVP-TSK-B22: dual writes (shared prod content bucket + legacy), reads stay legacy

    # Archive current version if present
    archive_key = None
    existing_content: Optional[bytes] = None
    try:
        existing = store.get_object(live_key)
        existing_content = existing["Body"].read()
    except s3.exceptions.NoSuchKey:
        logger.info("[GOVERNANCE] No existing version to archive for %s", uri)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "NoSuchKey":
            logger.info("[GOVERNANCE] No existing version to archive for %s", uri)
        else:
            logger.exception("Failed to read existing governance file")
            return _error(500, f"Failed to read existing governance file for archival: {exc}")
    except Exception as exc:
        logger.exception("Failed to read existing governance file")
        return _error(500, f"Failed to read existing governance file for archival: {exc}")

    # ENC-ISS-976: refuse a write that does not start from the live version.
    live_hash = hashlib.sha256(existing_content).hexdigest() if existing_content is not None else ""
    if live_hash and not if_match:
        return _error(
            428,
            f"if_match is required to update {file_name}: send the content_hash of the live version you edited. "
            "Nothing was written.",
            file_name=file_name,
            live_content_hash=live_hash,
        )
    if if_match and if_match != live_hash:
        logger.warning("[GOVERNANCE] Refused stale update of %s: if_match=%s live=%s", uri, if_match[:64], live_hash)
        return _error(
            412,
            f"{file_name} changed after the version you edited. Nothing was written. Read the live version, "
            "apply your change to it, and send its content_hash as if_match.",
            file_name=file_name,
            live_content_hash=live_hash or None,
        )

    if existing_content is not None:
        timestamp = _now_z().replace(":", "-")
        ext = pathlib.Path(file_name).suffix or ".md"
        archive_key = f"{S3_GOVERNANCE_HISTORY_PREFIX.rstrip('/')}/{file_name}/{timestamp}{ext}"
        try:
            store.put_object(
                archive_key,
                existing_content,
                ContentType="text/markdown; charset=utf-8",
                # ENC-TSK-Q26 (ENC-ISS-799): devops-recompute-governance derives the bundle
                # root from each object's SHA256 additional checksum and raises if one is
                # absent, so a write without this silently bricks every later recompute.
                ChecksumAlgorithm="SHA256",
                Metadata={
                    "change_summary": _s3_metadata_safe(change_summary),
                    "archived_at": _now_z(),
                    "previous_hash": live_hash,
                },
            )
            logger.info("[GOVERNANCE] Archived %s -> s3://%s/%s", uri, S3_BUCKET, archive_key)
        except Exception as exc:
            logger.exception("Failed to archive governance file")
            return _error(500, f"Failed to archive existing governance file; update aborted: {exc}")

    # Write new content to live path
    content_bytes = content.encode("utf-8")
    new_hash = hashlib.sha256(content_bytes).hexdigest()
    try:
        store.put_object(
            live_key,
            content_bytes,
            ContentType="text/markdown; charset=utf-8",
            # ENC-TSK-Q26 (ENC-ISS-799): required by devops-recompute-governance; omitting it
            # freezes the canonical governance-version record for the WHOLE bundle.
            ChecksumAlgorithm="SHA256",
            Metadata={
                "change_summary": _s3_metadata_safe(change_summary),
                "updated_at": _now_z(),
                "content_sha256": new_hash,
            },
        )
    except Exception as exc:
        logger.exception("Failed to write governance file to S3")
        return _error(500, f"Failed to write governance file to S3: {exc}")

    # ENC-TSK-Q26 (ENC-ISS-799): nudge the bundle-root recompute so the canonical record
    # converges in seconds instead of waiting up to an hour for the backstop rule.
    _trigger_governance_recompute_push(live_key)

    # The canonical governance-version record is written BY that recompute, so reading it
    # here necessarily returns the PRE-write value. Report it as pending rather than
    # presenting a known-stale hash as the post-write truth. If it still equals the hash
    # the caller supplied as its precondition, it demonstrably has not converged yet.
    canonical_hash = _compute_governance_hash_local()
    governance_hash_pending = (not canonical_hash) or canonical_hash == governance_hash
    logger.info(
        "[GOVERNANCE] Updated %s — content_hash=%s canonical=%s pending=%s",
        uri, new_hash, canonical_hash or "(unavailable)", governance_hash_pending,
    )

    result = {
        "status": "updated",
        "uri": uri,
        "s3_key": live_key,
        "content_hash": new_hash,
        "content_size_bytes": len(content_bytes),
        "governance_hash": canonical_hash,
        "governance_hash_pending": governance_hash_pending,
        "governance_hash_note": (
            "content_hash is this object's SHA256 and is final. governance_hash is the "
            "canonical bundle root maintained by devops-recompute-governance; when "
            "governance_hash_pending is true it has not yet absorbed this write. Re-read "
            "connection_health() or GET /api/v1/governance/hash before the next governed "
            "write, and do not read a lagging value as drift."
        ),
        "canonical_recompute_backstop_seconds": 3600,
        "updated_at": _now_z(),
    }
    if archive_key:
        result["archived_to"] = f"s3://{S3_BUCKET}/{archive_key}"

    # ENC-TSK-729: push-on-write sync — immediately refresh PWA document store
    _trigger_governance_doc_sync_push(file_name, new_hash)

    return _response(200, result)


def _handle_projects_list(event: Dict[str, Any]) -> Dict[str, Any]:
    """GET /api/v1/projects — list projects (read-only)."""
    qs = event.get("queryStringParameters") or {}
    status_filter = (qs.get("status") or "").strip()
    active_filter = (qs.get("active") or "").strip().lower()

    ddb = _get_ddb()
    scan_kwargs: Dict[str, Any] = {"TableName": PROJECTS_TABLE}

    filter_parts: List[str] = []
    expr_vals: Dict[str, Any] = {}

    if status_filter:
        filter_parts.append("#st = :status")
        expr_vals[":status"] = _serialize(status_filter)
    elif active_filter in ("true", "1"):
        filter_parts.append("#st = :active_prod")
        expr_vals[":active_prod"] = _serialize("active_production")

    if filter_parts:
        scan_kwargs["FilterExpression"] = " AND ".join(filter_parts)
        scan_kwargs["ExpressionAttributeValues"] = expr_vals
        scan_kwargs["ExpressionAttributeNames"] = {"#st": "status"}

    try:
        resp = ddb.scan(**scan_kwargs)
        items = [_deserialize(i) for i in resp.get("Items", [])]
        while resp.get("LastEvaluatedKey"):
            scan_kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]
            resp = ddb.scan(**scan_kwargs)
            items.extend([_deserialize(i) for i in resp.get("Items", [])])
    except Exception as exc:
        logger.exception("Failed to scan projects table")
        return _error(500, f"Failed to list projects: {exc}")

    for item in items:
        if "project_id" in item and "name" not in item:
            item["name"] = item["project_id"]

    return _response(200, {"projects": items, "count": len(items)})


def _handle_projects_get(project_id: str) -> Dict[str, Any]:
    """GET /api/v1/projects/{project_id} — get single project (read-only)."""
    ddb = _get_ddb()
    try:
        resp = ddb.get_item(
            TableName=PROJECTS_TABLE,
            Key={"project_id": _serialize(project_id)},
        )
    except Exception as exc:
        logger.exception("Failed to get project %s", project_id)
        return _error(500, f"Failed to get project: {exc}")

    item = resp.get("Item")
    if not item:
        return _error(404, f"Project '{project_id}' not found")

    project = _deserialize(item)
    if "project_id" in project and "name" not in project:
        project["name"] = project["project_id"]

    return _response(200, {"project": project})


def _code_repos_problem_response(status: int, message: str, problems: List[Dict[str, Any]]) -> Dict[str, Any]:
    """RFC 9457-shaped refusal; the first problem's code leads (SCAN_RUN_REQUIRED, DUPLICATE_REPO, ...)."""
    code = str((problems[0] if problems else {}).get("code") or "INVALID_INPUT")
    return _error(status, message, code=code, errors=problems)


def _code_repos_view(registry: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    rows = []
    for k in sorted(registry):
        row = registry[k]
        entry = dict(row["entry"])
        entry["project_id"] = row["project_id"]
        entry["effective_merge_mark"] = _code_repos.effective_merge_mark(row["entry"])
        rows.append(entry)
    return {
        "entries": rows,
        "count": len(rows),
        "readable": _code_repos.readable_repos(registry),
        "writable": _code_repos.writable_repos(registry),
        "unclassified": "fails closed",
    }


def _handle_code_repos_registry(event: Dict[str, Any]) -> Dict[str, Any]:
    """GET /api/v1/coordination/code-repos -- the registry computed from every project record."""
    try:
        registry = _code_repos.load_registry(_get_ddb(), PROJECTS_TABLE)
    except Exception as exc:
        logger.exception("Failed to load the repo registry")
        return _error(500, f"Failed to load repo registry: {exc}")
    return _response(200, _code_repos_view(registry))


def _handle_project_code_repos_get(project_id: str) -> Dict[str, Any]:
    """GET /api/v1/coordination/projects/{id}/code-repos -- this record's entries only (D-18)."""
    ddb = _get_ddb()
    try:
        resp = ddb.get_item(
            TableName=PROJECTS_TABLE,
            Key={"project_id": _serialize(project_id)},
            ConsistentRead=True,
            ProjectionExpression="project_id, code_repos",
        )
    except Exception as exc:
        logger.exception("Failed to get code_repos for %s", project_id)
        return _error(500, f"Failed to get project: {exc}")
    item = resp.get("Item")
    if not item:
        return _error(404, f"Project '{project_id}' not found")
    entries = _code_repos.project_entries(_deserialize(item))
    for e in entries:
        e["effective_merge_mark"] = _code_repos.effective_merge_mark(e)
    return _response(200, {"project_id": project_id, "entries": entries, "count": len(entries)})


def _code_repos_actor(claims: Dict[str, Any]) -> str:
    claims = claims or {}
    return str(claims.get("email") or claims.get("service_name") or claims.get("auth_mode") or "unknown")[:128]


def _write_project_code_repos(project_id: str, entries: List[Dict[str, Any]], claims: Dict[str, Any],
                              *, create_only: bool) -> None:
    ddb = _get_ddb()
    # The projects table, named statically (not **kwargs) so the write_kind stamp guard resolves it
    # as a different table: this record feeds no tracker or documents event source mapping.
    ddb.update_item(
        TableName=PROJECTS_TABLE,
        Key={"project_id": _serialize(project_id)},
        UpdateExpression="SET code_repos = :v, code_repos_updated_at = :t, code_repos_updated_by = :a",
        ExpressionAttributeValues={
            ":v": _serialize(entries),
            ":t": _serialize(_now_z()),
            ":a": _serialize(_code_repos_actor(claims)),
        },
        ConditionExpression=(
            "attribute_exists(project_id) AND attribute_not_exists(code_repos)"
            if create_only else "attribute_exists(project_id)"
        ),
    )


def _repo_add_card_problem(card: Optional[Dict[str, Any]]) -> str:
    """'' only when io approved exactly this card and it is being applied right now.

    The card is not trusted for its status alone: the decision log must verify, its decision must be a human
    approval by an allow-listed person, and the fingerprint io's click recorded must still match the payload."""
    if not card:
        return "the card was not found on this project"
    if card.get("mutation_type") != _repo_add.MUTATION_TYPE:
        return "the card is not a repo_add card"
    if card.get("status") != "applying" or card.get("applied_at"):
        return "the card is not an approved card being applied"
    log = _escalation_decision_log(card)
    decided = [e for e in log if e.get("event") == "decided"]
    if not _verify_decision_chain(log)[0] or len(decided) != 1:
        return "the card's decision log does not verify"
    actor = decided[0].get("actor") if isinstance(decided[0].get("actor"), dict) else {}
    if decided[0].get("verdict") != "approve" or actor.get("type") != "human":
        return "the card carries no human approval"
    approver = card.get("approved_by") if isinstance(card.get("approved_by"), dict) else {}
    if not _is_allowlisted_escalation_decider(approver):
        return "the card's approver is not on the approver allowlist"
    if decided[0].get("callHash") != _gate_call_hash(_escalation_call_basis(card, None)[0]):
        return "the card changed after it was approved"
    return ""


def _repo_add_github_call(token: str) -> Callable[[str, str, Any], Tuple[int, Any]]:
    """GitHub calls of one repo_add apply, with the one token minted for it."""
    def call(method: str, path: str, body: Any) -> Tuple[int, Any]:
        req = urllib.request.Request(
            f"https://api.github.com{path}", method=method,
            data=json.dumps(body).encode("utf-8") if body is not None else None,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                     "Content-Type": "application/json", "User-Agent": "enceladus-repo-add",
                     "X-GitHub-Api-Version": "2022-11-28"},
        )
        try:
            with urllib.request.urlopen(req, timeout=6) as resp:
                return resp.status, json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, json.loads(exc.read().decode() or "{}")
            except ValueError:
                return exc.code, {}
        except (OSError, ValueError) as exc:  # no answer, or not JSON: the outcome is unknown, a retry checks first
            return 503, {"error": type(exc).__name__}
    return call


def _grant_write_from_approved_card(ddb: Any, project_id: str, escalation_id: str, card: Dict[str, Any],
                                    payload: Dict[str, Any], raw: Dict[str, Any], stored: Any) -> Dict[str, Any]:
    """ENC-TSK-U28-0W: turn on the write mark of the one entry an approved card names. No GitHub call, no token.

    ``raw`` and ``stored`` are the caller's one consistent read of this project record; the write is refused when
    the list changed since."""
    name = str(payload["repo"])
    if name.split("/")[0].lower() != GITHUB_QUEUE_REPO.split("/")[0].lower():
        return _error(409, "Nothing was changed: the repository is in another organization.", code="REPO_ADD_REFUSED")
    rows = list(stored or [])
    at = [i for i, row in enumerate(rows) if isinstance(row, dict) and str(row.get("repo") or "").lower() == name.lower()]
    if len(at) != 1:
        return _error(409, f"Nothing was changed: {name} is listed {len(at)} times on this project, not once.", code="REPO_ADD_REFUSED")
    row = rows[at[0]]
    done = {"repo": row["repo"], "created": False, "already_registered": True, "write": True}
    if row.get("write") is True:  # an earlier run of this card got this far
        return _response(200, {"project_id": project_id, "added": done})
    problem = _repo_add.grant_problem(name, row)
    if problem:
        return _error(409, f"Nothing was changed: {problem}.", code="REPO_ADD_REFUSED")
    rows[at[0]] = {**row, "write": True}
    try:
        ddb.update_item(
            TableName=PROJECTS_TABLE,
            Key={"project_id": _serialize(project_id)},
            UpdateExpression="SET code_repos = :v, code_repos_updated_at = :t, code_repos_updated_by = :a",
            ExpressionAttributeValues={
                ":v": _serialize(rows), ":t": _serialize(_now_z()),
                ":a": _serialize(_code_repos_actor(card.get("approved_by") or {})), ":b": raw["code_repos"],
            },
            # nothing io changed on the list since it was read may be lost
            ConditionExpression="attribute_exists(project_id) AND code_repos = :b",
        )
    except Exception as exc:
        logger.exception("repo_add grant_write failed card=%s project=%s", escalation_id, project_id)
        return _error(409, f"The write mark of {name} was not confirmed ({type(exc).__name__}); retry the apply, it is safe.",
                      code="REPO_ADD_NOT_REGISTERED")
    logger.info("[SUCCESS] repo_add grant_write card=%s project=%s repo=%s", escalation_id, project_id, row["repo"])
    return _response(200, {"project_id": project_id, "added": done})


def _add_repo_from_approved_card(project_id: str, escalation_id: str) -> Dict[str, Any]:
    """Create or adopt the repository an approved card names, then add its entry to this project record."""
    ddb = _get_ddb()
    try:
        card = _read_escalation_item(project_id, escalation_id)
        problem = _repo_add_card_problem(card)
        if problem:
            logger.warning("repo_add refused card=%s project=%s reason=%s", escalation_id, project_id, problem)
            return _error(403, f"No repository was added: {problem}.", code="REPO_ADD_NOT_APPROVED")
        payload = _escalation_payload_dict(card)
        problem = _repo_add.validate_payload(payload)
        if problem:
            return _error(400, f"No repository was added: {problem}.", code="REPO_ADD_INVALID")
        raw = ddb.get_item(TableName=PROJECTS_TABLE, Key={"project_id": _serialize(project_id)}, ConsistentRead=True).get("Item")
        if not raw:
            return _error(404, f"Project '{project_id}' not found")
        project = _deserialize(raw)
        stored = project.get("code_repos")
        if not isinstance(stored, (list, type(None))):
            return _error(409, "No repository was added: this project's repository list is not a list.", code="REPO_ADD_REFUSED")
        if _repo_add.grants_write(payload):  # ENC-TSK-U28-0W
            return _grant_write_from_approved_card(ddb, project_id, escalation_id, card, payload, raw, stored)
        # The raw list of this one consistent read, not the computed registry: that is a scan, and it drops
        # entries that are invalid or listed twice.
        for row in stored or []:
            name = str(row.get("repo") or "") if isinstance(row, dict) else ""
            if name.lower() == str(payload["repo"]).lower():  # an earlier run of this card got this far
                return _response(200, {"project_id": project_id, "added": {
                    "repo": name, "created": False, "already_registered": True}})
        registry = _code_repos.load_registry(ddb, PROJECTS_TABLE)
        problem = _repo_add.placement_problem(payload, GITHUB_QUEUE_REPO.split("/")[0], registry)
        if problem:
            return _error(409, f"No repository was added: {problem}.", code="REPO_ADD_REFUSED")
        token = _shared_get_installation_token(_GitHubAppConfig(
            app_id=GITHUB_APP_ID, installation_id=GITHUB_INSTALLATION_ID,
            private_key_secret=GITHUB_PRIVATE_KEY_SECRET, region=SECRETS_REGION,
        ), scope=_CREATE_REPOSITORY_SCOPE)
        made = _repo_add.ensure(_repo_add_github_call(token), payload)
    except _repo_add.RepoAddError as exc:
        logger.warning("repo_add failed card=%s project=%s code=%s", escalation_id, project_id, exc.code)
        return _error(409, str(exc), code=exc.code)
    except Exception as exc:
        logger.exception("repo_add stopped card=%s project=%s", escalation_id, project_id)
        if isinstance(exc, _ScopedMintRefusedError) and "(422)" in str(exc):
            # GitHub's answer to a token request for a permission the installation does not hold.
            return _error(409, "No repository was added: the Enceladus GitHub App does not have the \"Repository creation\" "
                               "permission.", code="REPO_CREATION_PERMISSION_MISSING")
        return _error(502, f"No repository was registered: the apply stopped on {type(exc).__name__}; a retry is safe.",
                      code="REPO_ADD_FAILED")

    entry, problems = _code_repos.validate_entry(_repo_add.registry_entry(payload, made["repo"]))
    outcome = "created" if made["created"] else "found"
    if problems:
        return _error(500, f"{made['repo']} was {outcome} on GitHub but its registry entry is not valid.", code="REPO_ADD_NOT_REGISTERED")
    values = {
        ":v": _serialize(list(stored or []) + [entry]), ":t": _serialize(_now_z()),
        ":a": _serialize(_code_repos_actor(card.get("approved_by") or {})),
    }
    if "code_repos" in raw:
        values[":b"] = raw["code_repos"]
    try:
        ddb.update_item(
            TableName=PROJECTS_TABLE,
            Key={"project_id": _serialize(project_id)},
            UpdateExpression="SET code_repos = :v, code_repos_updated_at = :t, code_repos_updated_by = :a",
            ExpressionAttributeValues=values,
            # nothing io changed on the list since it was read may be lost
            ConditionExpression="attribute_exists(project_id) AND "
                                + ("code_repos = :b" if "code_repos" in raw else "attribute_not_exists(code_repos)"),
        )
    except Exception as exc:
        logger.exception("repo_add registry write failed card=%s project=%s", escalation_id, project_id)
        return _error(409, f"{made['repo']} was {outcome} on GitHub but not registered ({type(exc).__name__}); retry the apply, "
                           "it does not create it twice.", code="REPO_ADD_NOT_REGISTERED")
    logger.info("[SUCCESS] repo_add card=%s project=%s repo=%s created=%s", escalation_id, project_id, made["repo"], made["created"])
    return _response(200, {"project_id": project_id, "added": {**made, "already_registered": False}})


def _handle_project_code_repos_put(project_id: str, event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    """PUT /api/v1/coordination/projects/{id}/code-repos -- replace this record's list.

    io only (D-23, D-25, D-27: after the seed a mark changes only by io). The list is validated
    whole; a readable mark on an entry tied to other people needs a scan run id.

    ENC-TSK-U34: io's word can also reach this record as an approved repo_add card. The apply of that card
    sends {"escalation_id"} and nothing else; what is added is read from the card, never from the caller.
    """
    if (claims or {}).get("auth_mode") == "internal-key":
        try:
            card_body = _json_body(event)
        except ValueError:
            card_body = {}
        if isinstance(card_body, dict) and set(card_body) == {"escalation_id"}:
            return _add_repo_from_approved_card(project_id, str(card_body["escalation_id"] or ""))
    denied = _require_component_decider(claims)
    if denied:
        return denied
    try:
        body = _json_body(event)
    except ValueError as exc:
        return _error(400, str(exc))
    entries, problems = _code_repos.validate_entries(body.get("entries"))
    if problems:
        return _code_repos_problem_response(400, "code_repos entries refused", problems)
    ddb = _get_ddb()
    try:
        if not ddb.get_item(TableName=PROJECTS_TABLE, Key={"project_id": _serialize(project_id)},
                            ProjectionExpression="project_id").get("Item"):
            return _error(404, f"Project '{project_id}' not found")
        others = [r for r in _code_repos.load_registry(ddb, PROJECTS_TABLE).items()
                  if r[1]["project_id"] != project_id]
        taken = {k: v["project_id"] for k, v in others}
        clash = [
            {"pointer": f"/entries/{i}/repo", "code": "DUPLICATE_REPO",
             "message": f"{e['repo']} is already listed under project '{taken[e['repo'].lower()]}'"}
            for i, e in enumerate(entries) if e["repo"].lower() in taken
        ]
        if clash:
            return _code_repos_problem_response(409, "a repo has one home", clash)
        _write_project_code_repos(project_id, entries, claims, create_only=False)
    except Exception as exc:
        logger.exception("Failed to write code_repos for %s", project_id)
        return _error(500, f"Failed to write code_repos: {exc}")
    logger.info("[SUCCESS] code_repos set project=%s entries=%d actor=%s", project_id, len(entries), _code_repos_actor(claims))
    return _response(200, {"project_id": project_id, "entries": entries, "count": len(entries)})


# ---------------------------------------------------------------------------
# ENC-TSK-T66-0A: the delivery lease (BRD DOC-DAA271DB76AF 5.5, D-24, A-14).
#
# A lease is created ONLY by io's approval of a delivery_lease card (tracker_mutation apply). These
# two routes only read it and end it:
#   GET  /api/v1/coordination/delivery-leases?repo=owner/name[&session_id=ENC-SES-...]
#   POST /api/v1/coordination/delivery-leases/revoke   {"repo": "owner/name"}   (io only)
# ---------------------------------------------------------------------------

def _lease_home_project(repo: str) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    """(project_id, error response) for the project whose registry record lists this repo."""
    name = _delivery_lease.normalize_repo(repo)
    if not name:
        return None, _error(400, "repo must be 'owner/name'")
    registry = _code_repos.load_registry(_get_ddb(), PROJECTS_TABLE)
    found = _code_repos.lookup(registry, name)
    if not found:
        return None, _error(404, _code_repos.unclassified_refusal(name), code="REPO_NOT_REGISTERED")
    return str(found["project_id"]), None


def _lease_session_status(session_id: str) -> Optional[str]:
    session = _agent_id_alloc.get_session(session_id)
    return str(session.get("status") or "") if session else None


def _handle_delivery_lease_get(event: Dict[str, Any]) -> Dict[str, Any]:
    """GET /api/v1/coordination/delivery-leases -- the lease on a repo, or a check for one session."""
    qs = event.get("queryStringParameters") or {}
    repo = str(qs.get("repo") or "").strip()
    project_id, err = _lease_home_project(repo)
    if err:
        return err
    session_id = str(qs.get("session_id") or "").strip()
    try:
        if session_id:
            result = _delivery_lease.check(
                _get_ddb(), TRACKER_TABLE, project_id=project_id, repo=repo, session_id=session_id,
                session_status=_lease_session_status,
            )
            body = {"repo": repo, "session_id": session_id, **result.as_dict()}
            if not result.allowed:
                body["rule"] = _delivery_lease.WRITE_VERB_REFUSAL
            return _response(200, body)
        lease = _delivery_lease.read(_get_ddb(), TRACKER_TABLE, project_id, repo)
    except Exception as exc:
        logger.exception("delivery lease read failed")
        return _error(500, f"Failed to read the delivery lease: {type(exc).__name__}")
    return _response(200, {"repo": repo, "lease": _delivery_lease._public_view(lease) if lease else None})


def _require_lease_revoker(claims: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """io's revoke: BOTH existing checks, each on its own. The allow-list alone is not enough, because
    machine users in the human pool carry genuine ID tokens (ENC-TSK-M12); the human-principal check
    alone is not enough, because any human in the pool is not io. None when the caller may revoke."""
    if _is_human_cognito_principal(claims) and _is_allowlisted_escalation_decider(claims):
        return None
    logger.warning(
        "delivery lease revoke refused: auth_mode=%r token_use=%r email=%r",
        (claims or {}).get("auth_mode"), (claims or {}).get("token_use"), (claims or {}).get("email"),
    )
    return _error(
        403,
        "Ending a delivery lease requires an interactive human Cognito ID token for an identity on the "
        "approver allowlist. Internal-key, managed-token and machine principals are refused.",
        code="DELIVERY_LEASE_REVOKER_REQUIRED",
    )


def _handle_delivery_lease_revoke(event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    """POST /api/v1/coordination/delivery-leases/revoke -- io ends a lease. Human allow-listed principal only."""
    denied = _require_lease_revoker(claims)
    if denied:
        return denied
    try:
        body = _json_body(event)
    except ValueError as exc:
        return _error(400, str(exc))
    repo = str(body.get("repo") or "").strip()
    project_id, err = _lease_home_project(repo)
    if err:
        return err
    try:
        lease = _delivery_lease.revoke(
            _get_ddb(), TRACKER_TABLE, project_id=project_id, repo=repo, revoked_by=_code_repos_actor(claims),
            write_source={"channel": "mutation_api", "provider": "delivery_lease_revoke"},
        )
    except _delivery_lease.LeaseError as exc:
        status = 404 if exc.code == "NO_LEASE" else 409 if exc.code == "LEASE_CONFLICT" else 400
        return _error(status, str(exc), code=exc.code)
    except Exception as exc:
        logger.exception("delivery lease revoke failed")
        return _error(500, f"Failed to revoke the delivery lease: {type(exc).__name__}")
    logger.info("[SUCCESS] delivery lease revoked repo=%s actor=%s", repo, _code_repos_actor(claims))
    return _response(200, {"repo": repo, "lease": _delivery_lease._public_view(lease)})


def _handle_code_repos_seed(event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    """POST /api/v1/coordination/code-repos/seed -- the one W1 seed of the registry (D-27).

    Body {"seed": [{"project_id", "entry"}], "dry_run": bool}. The route seals itself: it refuses
    once any project record holds an entry, so the seed runs once per plane. Every row is checked
    before any write (unknown project, bad entry, repeated repo, D-25), and a write only creates
    a list where none exists. The run id of a clean scan is the only way a flagged entry is readable.
    """
    if not (_has_managed_permission(claims, "admin") or _is_cognito_session(claims)):
        return _error(403, "Seeding the repo registry needs an authenticated admin principal.")
    try:
        body = _json_body(event)
    except ValueError as exc:
        return _error(400, str(exc))
    ddb = _get_ddb()
    try:
        registry = _code_repos.load_registry(ddb, PROJECTS_TABLE)
        ids: List[str] = []
        scan_kwargs: Dict[str, Any] = {"TableName": PROJECTS_TABLE, "ProjectionExpression": "project_id"}
        while True:
            page = ddb.scan(**scan_kwargs)
            ids.extend(_deserialize(i)["project_id"] for i in page.get("Items", []))
            if not page.get("LastEvaluatedKey"):
                break
            scan_kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]
        plan, problems = _code_repos.plan_seed(body.get("seed"), ids, registry)
        if problems:
            sealed = problems[0].get("code") == "ALREADY_SEEDED"
            return _code_repos_problem_response(409 if sealed else 422, "registry seed refused; nothing written", problems)
        if body.get("dry_run") is True:
            return _response(200, {"dry_run": True, "projects": sorted(plan), "entries": sum(len(v) for v in plan.values())})
        written: List[str] = []
        for pid in sorted(plan):
            try:
                _write_project_code_repos(pid, plan[pid], claims, create_only=True)
                written.append(pid)
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                    return _error(409, f"Project '{pid}' already holds code_repos; written before this stop: {written}",
                                  code="ALREADY_SEEDED")
                raise
    except Exception as exc:
        logger.exception("Failed to seed the repo registry")
        return _error(500, f"Failed to seed repo registry: {exc}")
    logger.info("[SUCCESS] code_repos seeded projects=%d actor=%s", len(written), _code_repos_actor(claims))
    return _response(200, {"seeded": True, "projects": written, "entries": sum(len(v) for v in plan.values())})


def _normalize_permissions(raw_value: Any) -> List[str]:
    raw_list: List[str] = []
    if isinstance(raw_value, list):
        raw_list = [str(v or "").strip().lower() for v in raw_value]
    elif isinstance(raw_value, str):
        raw_list = [part.strip().lower() for part in raw_value.split(",")]
    normalized: List[str] = []
    for item in raw_list:
        if not item:
            continue
        if item not in AUTH_ALLOWED_PERMISSIONS:
            raise ValueError(f"Unsupported permission '{item}'. Allowed: {sorted(AUTH_ALLOWED_PERMISSIONS)}")
        if item not in normalized:
            normalized.append(item)
    return normalized or ["read"]


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _token_policy_id_from_plain(token: str) -> str:
    return f"{AUTH_TOKEN_POLICY_PREFIX}{_hash_token(token)}"


def _obfuscate_token(token: str) -> str:
    if len(token) <= 10:
        return "*" * len(token)
    return f"{token[:6]}...{token[-4:]}"


def _build_managed_token_payload(item: Dict[str, Any]) -> Dict[str, Any]:
    created_at = str(item.get("created_at") or "")
    now_ts = int(time.time())
    try:
        created_ts = int(datetime.fromisoformat(created_at.replace("Z", "+00:00")).timestamp()) if created_at else None
    except Exception:
        created_ts = None
    return {
        "token_id": str(item.get("token_id") or ""),
        "service_name": str(item.get("service_name") or ""),
        "status": str(item.get("status") or "active"),
        "permissions": item.get("permissions") or ["read"],
        "created_at": created_at,
        "updated_at": str(item.get("updated_at") or ""),
        "last_used_at": str(item.get("last_used_at") or ""),
        "token_age_seconds": (now_ts - created_ts) if created_ts else None,
        "token_masked": str(item.get("token_masked") or ""),
    }


def _list_managed_service_tokens() -> List[Dict[str, Any]]:
    ddb = _get_ddb()
    scan_kwargs: Dict[str, Any] = {"TableName": AUTH_TOKENS_TABLE}
    out: List[Dict[str, Any]] = []
    while True:
        resp = ddb.scan(**scan_kwargs)
        for raw in resp.get("Items", []):
            item = _deserialize(raw)
            policy_id = str(item.get("policy_id") or "")
            if not policy_id.startswith(AUTH_TOKEN_POLICY_PREFIX):
                continue
            out.append(_build_managed_token_payload(item))
        if "LastEvaluatedKey" not in resp:
            break
        scan_kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]
    out.sort(key=lambda row: row.get("service_name", ""))
    return out


def _load_managed_service_token(internal_key: str) -> Optional[Dict[str, Any]]:
    key = str(internal_key or "").strip()
    if not key:
        return None
    ddb = _get_ddb()
    try:
        resp = ddb.get_item(
            TableName=AUTH_TOKENS_TABLE,
            Key={"policy_id": _serialize(_token_policy_id_from_plain(key))},
        )
    except Exception:
        logger.exception("Managed token lookup failed")
        return None
    item = resp.get("Item")
    if not item:
        return None
    decoded = _deserialize(item)
    if str(decoded.get("status") or "active").lower() != "active":
        return None
    return decoded


def _touch_managed_service_token_usage(policy_id: str) -> None:
    if not policy_id:
        return
    try:
        _get_ddb().update_item(
            TableName=AUTH_TOKENS_TABLE,
            Key={"policy_id": _serialize(policy_id)},
            UpdateExpression="SET last_used_at = :last, updated_at = :updated",
            ExpressionAttributeValues={
                ":last": _serialize(_now_z()),
                ":updated": _serialize(_now_z()),
            },
        )
    except Exception:
        logger.warning("Failed to update last_used_at for managed token %s", policy_id)


def _touch_oauth_client_by_service_name(service_name: str) -> None:
    """Best-effort update of last_used_at on any OAuth client sharing the same service_name."""
    if not service_name:
        return
    try:
        ddb = _get_ddb()
        resp = ddb.scan(
            TableName=AUTH_TOKENS_TABLE,
            FilterExpression="begins_with(policy_id, :prefix) AND service_name = :sn",
            ExpressionAttributeValues={
                ":prefix": _serialize(OAUTH_CLIENT_POLICY_PREFIX),
                ":sn": _serialize(service_name),
            },
            ProjectionExpression="policy_id",
        )
        now = _now_z()
        for raw in resp.get("Items", []):
            ddb.update_item(
                TableName=AUTH_TOKENS_TABLE,
                Key={"policy_id": raw["policy_id"]},
                UpdateExpression="SET last_used_at = :lu, updated_at = :ua",
                ExpressionAttributeValues={
                    ":lu": _serialize(now),
                    ":ua": _serialize(now),
                },
            )
    except Exception:
        logger.warning("Failed to update last_used_at for OAuth client (service: %s)", service_name)


def _handle_auth_tokens_list() -> Dict[str, Any]:
    try:
        tokens = _list_managed_service_tokens()
    except Exception as exc:
        logger.exception("Failed to list managed auth tokens")
        return _error(500, f"Failed to list managed auth tokens: {exc}")
    return _response(200, {"tokens": tokens, "count": len(tokens)})


def _handle_agent_credential_issue(event: Dict[str, Any]) -> Dict[str, Any]:
    """POST /api/v1/coordination/agents/credentials — issue a credential for an identity.

    Body: {"agent_identity_id": "ENC-AGT-NNN", "rotated_from": "<optional parent CRED>"}.
    The credential id is minted server-side (callers may never supply it). The persisted
    row streams to graph_sync, which projects the :AgentCredential node + OWNED_BY edge
    (and DERIVED_FROM when rotated_from is set) asynchronously — NO synchronous Neo4j call.
    """
    try:
        body = _json_body(event)
    except ValueError as exc:
        return _error(400, str(exc))

    agent_identity_id = str(body.get("agent_identity_id") or "").strip()
    if not agent_identity_id:
        return _error(400, "agent_identity_id is required")
    rotated_from = str(body.get("rotated_from") or "").strip()
    try:
        item = _agent_id_alloc.issue_credential(
            agent_identity_id=agent_identity_id,
            rotated_from=rotated_from,
            caller_payload=body,
        )
    except _agent_id_alloc.CallerSuppliedIdError as exc:
        return _error(400, str(exc))
    except ValueError as exc:
        return _error(400, str(exc))
    except Exception as exc:  # noqa: BLE001
        logger.exception("Failed to issue agent credential")
        return _error(500, f"Failed to issue agent credential: {exc}")
    return _response(201, {"success": True, "credential": item})


def _handle_agent_credential_rotate(credential_id: str, event: Dict[str, Any]) -> Dict[str, Any]:
    """POST /api/v1/coordination/agents/credentials/{id}/rotate — rotate a credential.

    Issues a successor credential (rotated_from={id}) then revokes the parent
    (reason='rotated', NON-cascading). Returns {new_credential, revoked_parent}.
    """
    try:
        result = _agent_id_alloc.rotate_credential(credential_id)
    except ValueError as exc:
        return _error(404 if "not found" in str(exc).lower() else 409, str(exc))
    except Exception as exc:  # noqa: BLE001
        logger.exception("Failed to rotate agent credential %s", credential_id)
        return _error(500, f"Failed to rotate agent credential: {exc}")
    return _response(200, {"success": True, **result})


def _handle_agent_credential_revoke(credential_id: str, event: Dict[str, Any]) -> Dict[str, Any]:
    """POST /api/v1/coordination/agents/credentials/{id}/revoke — revoke + cascade.

    Body: {"reason": "<optional>"}. Revokes the credential and cascades (DynamoDB-side):
    retires bound sessions and recursively revokes rotation descendants. The graph edges
    reflect the cascade asynchronously once the stream events flow through graph_sync.
    """
    try:
        body = _json_body(event)
    except ValueError as exc:
        return _error(400, str(exc))
    reason = str(body.get("reason") or "revoked").strip() or "revoked"
    try:
        summary = _agent_id_alloc.revoke_credential(credential_id, reason)
    except ValueError as exc:
        return _error(404, str(exc))
    except Exception as exc:  # noqa: BLE001
        logger.exception("Failed to revoke agent credential %s", credential_id)
        return _error(500, f"Failed to revoke agent credential: {exc}")
    return _response(200, {"success": True, **summary})


# ---------------------------------------------------------------------------
# ENC-TSK-I38 — Agent identity handlers (agent.*) — ported to v4/main by ENC-TSK-J43
# ---------------------------------------------------------------------------

def _agent_field_problem(exc: "_agent_id_alloc.AgentFieldRejected") -> Dict[str, Any]:
    """RFC 9457 problem response for a fail-closed identity-gate rejection (ENC-TSK-R81-0A)."""
    is_fk = exc.field == "agent_type_id"
    status = 422 if is_fk else 400
    slug = "agent-type-not-active" if is_fk else f"{exc.field}-not-in-enum"
    ext: Dict[str, Any] = {
        "type": f"https://jreese.net/enceladus/problems/{slug}",
        "title": "agent_type_id is not an active agent type" if is_fk else f"{exc.field} is not an allowed value",
        "status": status,
        "detail": str(exc),
        "field": exc.field,
        "reason": exc.reason,
        exc.field: exc.value,
    }
    if is_fk:
        ext["see"] = {"action": "agent.type.list", "endpoint": "GET /api/v1/coordination/agents/types"}
    else:
        ext["allowed"] = list(exc.allowed)
    resp = _error(status, str(exc), code="AGENT_TYPE_NOT_ACTIVE" if is_fk else "INVALID_ENUM", retryable=False, **ext)
    resp["headers"]["Content-Type"] = "application/problem+json"
    return resp


def _agent_register_gate(agent_type_id: str, runtime: Any) -> Tuple[Optional[Dict[str, Any]], str]:
    """ENC-TSK-R81-0A / ENC-FTR-146 AC-4/5: fail-closed FK + runtime enum gate for agent.register.

    Returns (problem_response, "") on rejection, else (None, canonical_runtime). A directory
    read failure fails closed (5xx), never open.
    """
    try:
        _agent_id_alloc.require_active_agent_type(agent_type_id)
        return None, _agent_id_alloc.resolve_runtime(runtime)
    except _agent_id_alloc.AgentFieldRejected as exc:
        return _agent_field_problem(exc), ""
    except (BotoCoreError, ClientError) as exc:
        logger.exception("[ERROR] agent-type FK gate read failed: %s", exc)
        return _error(500, "Agent-type directory read failed; registration refused"), ""


def _handle_agent_session_register(event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    """POST /api/v1/coordination/agents/sessions — mint a new ENC-SES-NNN session."""
    body = _json_body(event) or {}
    if body.get("session_id"):
        return _error(400, "session_id must not be provided — ids are minted server-side (ENC-TSK-B99)", retryable=False)
    agent_type_id = str(body.get("agent_type_id") or "").strip()
    runtime = str(body.get("runtime") or "").strip()
    parent_session_id = str(body.get("parent_session_id") or "root").strip()
    status = str(body.get("status") or "allocated").strip()
    # ENC-TSK-J43: optional credential binding (ENC-FTR-074 Ph3). Omitting it is fully
    # backward-compatible — the session is minted credential-less exactly as before.
    credential_id = str(body.get("credential_id") or "").strip()
    if not agent_type_id:
        return _error(400, "agent_type_id is required", retryable=False)
    if not runtime:
        return _error(400, "runtime is required", retryable=False)
    if status not in _agent_id_alloc.SESSION_STATUSES:
        return _error(400, f"status must be one of {list(_agent_id_alloc.SESSION_STATUSES)}", retryable=False)
    gate_error, runtime = _agent_register_gate(agent_type_id, body.get("runtime"))
    if gate_error:
        return gate_error
    if body.get("dry_run"):
        return _response(200, {"dry_run": True, "would_register": {
            "agent_type_id": agent_type_id, "runtime": runtime,
            "parent_session_id": parent_session_id, "status": status,
        }})
    try:
        item = _agent_id_alloc.mint_session_id(
            agent_type_id=agent_type_id,
            runtime=runtime,
            parent_session_id=parent_session_id,
            status=status,
            credential_id=credential_id,
            increment_usage=True,  # ENC-TSK-R81-0H / FTR-146 AC-6: atomic usage_count ADD
            caller_payload=body,
        )
    except _agent_id_alloc.CallerSuppliedIdError as exc:
        return _error(400, str(exc), retryable=False)
    except ValueError as exc:
        # Invalid status or invalid/inactive credential_id (ENC-TSK-J43).
        return _error(400, str(exc), retryable=False)
    except _agent_id_alloc.IdAllocationError as exc:
        logger.exception("[ERROR] mint_session_id failed: %s", exc)
        return _error(500, "Failed to allocate session id — see Lambda logs")
    return _response(201, {"session": _agent_id_alloc.public_session(item)})


def _handle_agent_session_claim(event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    """POST /api/v1/coordination/agents/sessions/claim — flip allocated → claimed."""
    body = _json_body(event) or {}
    session_id = str(body.get("session_id") or "").strip()
    expected_agent_type_id = str(body.get("expected_agent_type_id") or "").strip() or None
    if not session_id:
        return _error(400, "session_id is required", retryable=False)
    # ENC-TSK-R81-0A: a caller-supplied agent_type_id is FK-gated. The stored agent_type_id of
    # a session minted before the gate is NOT re-validated, so pre-gate allocations still claim.
    if expected_agent_type_id:
        try:
            _agent_id_alloc.require_active_agent_type(expected_agent_type_id)
        except _agent_id_alloc.AgentFieldRejected as exc:
            return _agent_field_problem(exc)
        except (BotoCoreError, ClientError) as exc:
            logger.exception("[ERROR] agent-type FK gate read failed: %s", exc)
            return _error(500, "Agent-type directory read failed; claim refused")
    try:
        item = _agent_id_alloc.claim_session(session_id, expected_agent_type_id=expected_agent_type_id)
    except ValueError as exc:
        return _error(400, str(exc), retryable=False)
    except (BotoCoreError, ClientError) as exc:
        logger.exception("[ERROR] claim_session failed: %s", exc)
        return _error(500, "DynamoDB error during session claim")
    # ENC-ISS-441 / ENC-TSK-J92: a successful claim mints the session's SCI. A claim
    # without an SCI would wedge the session at the Ph3 enforcement gate, so a mint
    # failure is a hard error — the caller should retire this session and register anew.
    try:
        sci = _agent_id_alloc.mint_sci(item)
    except (ValueError, BotoCoreError, ClientError) as exc:
        logger.exception("[ERROR] mint_sci failed after claim of %s: %s", session_id, exc)
        return _error(
            500,
            "Session claimed but SCI mint failed — retire this session (agent.retire) "
            "and register a new one",
        )
    # ENC-ISS-953: the caller gets its SCI once, at the top-level "sci" field below, and nowhere
    # else: the session item in the answer is the public form (has_sci, never the token).
    item["sci_token_id"] = sci["token_id"]
    return _response(
        200,
        {
            "session": _agent_id_alloc.public_session(item),
            "sci": sci["token_id"],
            "sci_issued_at": sci["issued_at"],
            "sci_ttl_seconds": _agent_id_alloc.SCI_TTL_SECONDS,
        },
    )


def _handle_agent_session_list(event: Dict[str, Any]) -> Dict[str, Any]:
    """GET /api/v1/coordination/agents/sessions — live session directory."""
    params = event.get("queryStringParameters") or {}
    status = str(params.get("status") or "").strip() or None
    agent_type_id = str(params.get("agent_type_id") or "").strip() or None
    if status and status not in _agent_id_alloc.SESSION_STATUSES:
        return _error(400, f"status must be one of {list(_agent_id_alloc.SESSION_STATUSES)}", retryable=False)
    try:
        sessions = _agent_id_alloc.list_sessions(status=status, agent_type_id=agent_type_id)
    except (BotoCoreError, ClientError) as exc:
        logger.exception("[ERROR] list_sessions failed: %s", exc)
        return _error(500, "Failed to list sessions")
    # ENC-ISS-953: list_sessions scans whole items; the answer carries the public form only.
    sessions = [_agent_id_alloc.public_session(s) for s in sessions]
    return _response(200, {"sessions": sessions, "count": len(sessions)})


def _handle_agent_session_get(session_id: str) -> Dict[str, Any]:
    """GET /api/v1/coordination/agents/sessions/{id} — single session detail
    (ENC-TSK-L35: B67 PWA2.0 session detail + worklog mirroring).

    Returns the session item in its public form (ENC-ISS-953: SESSION_NODE_PROPERTIES
    plus post-mint attributes: last_activity_at, updated_at, has_sci in place of the
    stored token, credential_id, and — as of ENC-TSK-L35 — the mirrored ``history`` list
    populated by tracker_mutation._mirror_worklog_to_session whenever this
    session appends a worklog entry to any record).
    """
    if not session_id:
        return _error(400, "session_id is required", retryable=False)
    try:
        session = _agent_id_alloc.get_session(session_id)
    except (BotoCoreError, ClientError) as exc:
        logger.exception("[ERROR] get_session failed for %s: %s", session_id, exc)
        return _error(500, "Failed to fetch session")
    if session is None:
        return _error(404, f"Session not found: {session_id}", retryable=False)
    return _response(200, {"session": _agent_id_alloc.public_session(session)})


def _handle_agent_session_retire(
    session_id: str, event: Dict[str, Any], claims: Dict[str, Any]
) -> Dict[str, Any]:
    """POST /api/v1/coordination/agents/sessions/{id}/retire — graceful close.

    ENC-TSK-U28-0P: ending a session releases the tasks it holds, so a session that holds any is ended with its own
    claim ("sci" in the body) or by a signed-in person. One that holds nothing is ended as before."""
    if not session_id:
        return _error(400, "session_id is required", retryable=False)
    try:
        result = _agent_id_alloc.retire_session_with_checkout_release(
            session_id, reason="explicit_retire", claim=_json_body(event).get("sci"),
            may_release=_is_human_cognito_principal(claims),
        )
    except _agent_id_alloc.SessionHoldsTasks as exc:
        return _error(
            403,
            f"Session {session_id} holds {len(exc.task_ids)} checked-out task(s), and ending it would release them. "
            "Pass the session's own Session Claim ID as sci, or release the tasks first. Nothing was changed.",
            code="SCI_REQUIRED",
            retryable=False,
            session_id=session_id,
            held_tasks=exc.task_ids[:20],
        )
    except ValueError as exc:
        return _error(400, str(exc), retryable=False)
    except (BotoCoreError, ClientError) as exc:
        logger.exception("[ERROR] retire_session failed: %s", exc)
        return _error(500, "DynamoDB error during session retire")
    payload: Dict[str, Any] = {
        "session": _agent_id_alloc.public_session(result["session"]),
        "sci_revoked": bool(result.get("sci_revoked")),
        "released_task_count": int(result.get("released_task_count") or 0),
        "released_tasks": result.get("released_tasks", []),
    }
    return _response(200, payload)


def _handle_agent_session_checkout_release_backfill(event: Dict[str, Any]) -> Dict[str, Any]:
    """POST /api/v1/coordination/agents/sessions/checkout-release-backfill.

    One-time operational repair for tasks whose checkout owner is an already-retired
    ENC-SES session. It is status-neutral: only checkout ownership fields are released.
    """
    body = _json_body(event) or {
        key: event[key] for key in ("dry_run", "session_ids") if key in event
    }
    raw_session_ids = body.get("session_ids")
    session_ids = None
    if raw_session_ids is not None:
        if not isinstance(raw_session_ids, list):
            return _error(400, "session_ids must be a list when supplied", retryable=False)
        session_ids = [str(sid).strip() for sid in raw_session_ids if str(sid).strip()]
    try:
        summary = _agent_id_alloc.release_checkouts_for_retired_sessions(
            dry_run=bool(body.get("dry_run", False)),
            session_ids=session_ids,
        )
    except ValueError as exc:
        return _error(400, str(exc), retryable=False)
    except (BotoCoreError, ClientError) as exc:
        logger.exception("[ERROR] checkout-release backfill failed: %s", exc)
        return _error(500, "DynamoDB error during checkout-release backfill")
    return _response(200, summary)


def _handle_agent_type_list(event: Dict[str, Any]) -> Dict[str, Any]:
    """GET /api/v1/coordination/agents/types — agent-type directory."""
    params = event.get("queryStringParameters") or {}
    status = str(params.get("status") or "").strip() or None
    if status and status not in _agent_id_alloc.AGENT_TYPE_STATUSES:
        return _error(400, f"status must be one of {list(_agent_id_alloc.AGENT_TYPE_STATUSES)}", retryable=False)
    try:
        types = _agent_id_alloc.list_agent_types(status=status)
    except (BotoCoreError, ClientError) as exc:
        logger.exception("[ERROR] list_agent_types failed: %s", exc)
        return _error(500, "Failed to list agent types")
    return _response(200, {"agent_types": types, "count": len(types)})


def _handle_agent_type_register(event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    """POST /api/v1/coordination/agents/types — idempotent agent-type registration."""
    body = _json_body(event) or {}
    if body.get("agent_type_id"):
        return _error(400, "agent_type_id must not be provided — ids are minted server-side (ENC-TSK-B99)", retryable=False)
    # ENC-TSK-R80-0F / ENC-FTR-146: canonicalize surface/model(/runtime) to the documented
    # normal form so spelling variants resolve to one agent type; surface is then a closed
    # enum (ENC-TSK-R81-0A).
    _nf = _agent_id_alloc.canonicalize_agent_type_fields(
        body.get("surface"), body.get("model"), body.get("runtime")
    )
    surface = _nf["surface"]
    model = _nf["model"]
    cost_tier = str(body.get("cost_tier") or "").strip()
    if not surface:
        return _error(400, "surface is required", retryable=False)
    try:
        _agent_id_alloc.validate_surface(surface)  # ENC-TSK-R81-0A: closed surface enum
    except _agent_id_alloc.AgentFieldRejected as exc:
        return _agent_field_problem(exc)
    if not model:
        return _error(400, "model is required", retryable=False)
    if not cost_tier:
        return _error(400, "cost_tier is required", retryable=False)
    try:
        existing = _agent_id_alloc.find_agent_type(surface=surface, model=model)
        if existing:
            return _response(200, {"agent_type": existing, "created": False, "normal_form": _nf})
        item = _agent_id_alloc.mint_agent_type_id(
            surface=surface,
            model=model,
            cost_tier=cost_tier,
            caller_payload=body,
        )
    except _agent_id_alloc.CallerSuppliedIdError as exc:
        return _error(400, str(exc), retryable=False)
    except _agent_id_alloc.IdAllocationError as exc:
        logger.exception("[ERROR] mint_agent_type_id failed: %s", exc)
        return _error(500, "Failed to allocate agent type id — see Lambda logs")
    except (BotoCoreError, ClientError) as exc:
        logger.exception("[ERROR] agent_type register DDB error: %s", exc)
        return _error(500, "DynamoDB error during agent type registration")
    return _response(201, {"agent_type": item, "created": True, "normal_form": _nf})


def _handle_auth_tokens_create(event: Dict[str, Any]) -> Dict[str, Any]:
    try:
        body = _json_body(event)
    except ValueError as exc:
        return _error(400, str(exc))

    service_name = str(body.get("service_name") or "").strip()
    if not service_name:
        return _error(400, "service_name is required")
    permissions_raw = body.get("permissions")
    try:
        permissions = _normalize_permissions(permissions_raw if permissions_raw is not None else ["read"])
    except ValueError as exc:
        return _error(400, str(exc))

    token_id = f"TOK-{uuid.uuid4().hex[:12].upper()}"
    plain = f"enc_svc_{uuid.uuid4().hex}{uuid.uuid4().hex}"
    policy_id = _token_policy_id_from_plain(plain)
    now = _now_z()
    item = {
        "policy_id": _serialize(policy_id),
        "record_type": _serialize("service_token"),
        "token_id": _serialize(token_id),
        "service_name": _serialize(service_name),
        "permissions": _serialize(permissions),
        "status": _serialize("active"),
        "token_masked": _serialize(_obfuscate_token(plain)),
        "created_at": _serialize(now),
        "updated_at": _serialize(now),
        "last_used_at": _serialize(""),
    }
    try:
        _get_ddb().put_item(
            TableName=AUTH_TOKENS_TABLE,
            Item=item,
            ConditionExpression="attribute_not_exists(policy_id)",
        )
    except Exception as exc:
        logger.exception("Failed to create managed auth token")
        return _error(500, f"Failed to create managed auth token: {exc}")

    payload = _build_managed_token_payload(_deserialize(item))
    payload["token"] = plain
    return _response(201, {"success": True, "token": payload})


def _handle_auth_token_delete(token_id: str) -> Dict[str, Any]:
    token_id = str(token_id or "").strip()
    if not token_id:
        return _error(400, "token_id is required")
    ddb = _get_ddb()
    try:
        scan_resp = ddb.scan(
            TableName=AUTH_TOKENS_TABLE,
            FilterExpression="#token_id = :tid",
            ExpressionAttributeNames={"#token_id": "token_id"},
            ExpressionAttributeValues={":tid": _serialize(token_id)},
        )
        if not scan_resp.get("Items"):
            return _error(404, f"Token '{token_id}' not found")
        policy_id = str(_deserialize(scan_resp["Items"][0]).get("policy_id") or "")
        ddb.delete_item(
            TableName=AUTH_TOKENS_TABLE,
            Key={"policy_id": _serialize(policy_id)},
        )
    except Exception as exc:
        logger.exception("Failed to delete managed auth token")
        return _error(500, f"Failed to delete managed auth token: {exc}")
    return _response(200, {"success": True, "token_id": token_id, "deleted": True})


def _handle_auth_permissions_update(token_id: str, event: Dict[str, Any]) -> Dict[str, Any]:
    try:
        body = _json_body(event)
    except ValueError as exc:
        return _error(400, str(exc))
    try:
        permissions = _normalize_permissions(body.get("permissions"))
    except ValueError as exc:
        return _error(400, str(exc))
    ddb = _get_ddb()
    try:
        scan_resp = ddb.scan(
            TableName=AUTH_TOKENS_TABLE,
            FilterExpression="#token_id = :tid",
            ExpressionAttributeNames={"#token_id": "token_id"},
            ExpressionAttributeValues={":tid": _serialize(token_id)},
        )
        if not scan_resp.get("Items"):
            return _error(404, f"Token '{token_id}' not found")
        item = _deserialize(scan_resp["Items"][0])
        policy_id = str(item.get("policy_id") or "")
        ddb.update_item(
            TableName=AUTH_TOKENS_TABLE,
            Key={"policy_id": _serialize(policy_id)},
            UpdateExpression="SET permissions = :permissions, updated_at = :updated",
            ExpressionAttributeValues={
                ":permissions": _serialize(permissions),
                ":updated": _serialize(_now_z()),
            },
        )
    except Exception as exc:
        logger.exception("Failed to update managed auth token permissions")
        return _error(500, f"Failed to update managed auth token permissions: {exc}")
    return _response(200, {"success": True, "token_id": token_id, "permissions": permissions})


# ---------------------------------------------------------------------------
# OAuth client management (ENC-FTR-031)
# ---------------------------------------------------------------------------


def _build_oauth_client_payload(item: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "client_id": str(item.get("client_id") or ""),
        "service_name": str(item.get("service_name") or ""),
        "grant_types": item.get("grant_types") or [],
        "redirect_uris": item.get("redirect_uris") or [],
        "permissions": item.get("permissions") or ["read"],
        "status": str(item.get("status") or "active"),
        "created_at": str(item.get("created_at") or ""),
        "updated_at": str(item.get("updated_at") or ""),
        "last_used_at": str(item.get("last_used_at") or ""),
    }


def _list_oauth_clients() -> List[Dict[str, Any]]:
    ddb = _get_ddb()
    scan_kwargs: Dict[str, Any] = {"TableName": AUTH_TOKENS_TABLE}
    out: List[Dict[str, Any]] = []
    while True:
        resp = ddb.scan(**scan_kwargs)
        for raw in resp.get("Items", []):
            item = _deserialize(raw)
            policy_id = str(item.get("policy_id") or "")
            if not policy_id.startswith(OAUTH_CLIENT_POLICY_PREFIX):
                continue
            out.append(_build_oauth_client_payload(item))
        if "LastEvaluatedKey" not in resp:
            break
        scan_kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]
    out.sort(key=lambda row: row.get("service_name", ""))
    return out


def _handle_oauth_clients_list() -> Dict[str, Any]:
    try:
        clients = _list_oauth_clients()
    except Exception as exc:
        logger.exception("Failed to list OAuth clients")
        return _error(500, f"Failed to list OAuth clients: {exc}")
    return _response(200, {"oauth_clients": clients, "count": len(clients)})


def _register_cognito_user_pool_client(
    service_name: str,
    redirect_uris: List[str],
    grant_types: List[str],
) -> Dict[str, Any]:
    """Register an OAuth client in the Cognito User Pool.

    Returns dict with cognito_client_id, cognito_client_secret, and oauth_endpoints.
    """
    pool_id = COGNITO_USER_POOL_ID
    if not pool_id:
        raise ValueError("COGNITO_USER_POOL_ID not configured")

    cognito = _get_cognito()
    cognito_region = _resolve_cognito_region()
    cognito_domain = f"https://enceladus-status-356364570033.auth.{cognito_region}.amazoncognito.com"

    # Map grant_types to Cognito AllowedOAuthFlows
    oauth_flows: List[str] = []
    if "authorization_code" in grant_types:
        oauth_flows.append("code")
    if "client_credentials" in grant_types:
        oauth_flows.append("client_credentials")
    if "implicit" in grant_types:
        oauth_flows.append("implicit")
    if not oauth_flows:
        oauth_flows = ["code"]

    callback_urls = redirect_uris if redirect_uris else ["https://oauth.pstmn.io/v1/callback"]

    create_kwargs: Dict[str, Any] = {
        "UserPoolId": pool_id,
        "ClientName": f"enceladus-oauth-{service_name}",
        "GenerateSecret": True,
        "AllowedOAuthFlows": oauth_flows,
        "AllowedOAuthScopes": ["openid", "email", "profile"],
        "CallbackURLs": callback_urls,
        "AllowedOAuthFlowsUserPoolClient": True,
        "SupportedIdentityProviders": ["COGNITO"],
        "ExplicitAuthFlows": ["ALLOW_REFRESH_TOKEN_AUTH"],
        "TokenValidityUnits": {
            "AccessToken": "hours",
            "IdToken": "hours",
            "RefreshToken": "days",
        },
        "AccessTokenValidity": 1,
        "IdTokenValidity": 1,
        "RefreshTokenValidity": 30,
    }

    resp = cognito.create_user_pool_client(**create_kwargs)
    client_data = resp["UserPoolClient"]

    return {
        "cognito_client_id": client_data["ClientId"],
        "cognito_client_secret": client_data.get("ClientSecret", ""),
        "oauth_endpoints": {
            "authorization_url": f"{cognito_domain}/oauth2/authorize",
            "token_url": f"{cognito_domain}/oauth2/token",
            "userinfo_url": f"{cognito_domain}/oauth2/userInfo",
            "cognito_domain": cognito_domain,
        },
    }


def _handle_oauth_clients_create(event: Dict[str, Any]) -> Dict[str, Any]:
    try:
        body = _json_body(event)
    except ValueError as exc:
        return _error(400, str(exc))

    client_id = str(body.get("client_id") or "").strip()
    if not client_id:
        return _error(400, "client_id is required")
    service_name = str(body.get("service_name") or "").strip()
    if not service_name:
        return _error(400, "service_name is required")

    grant_types = body.get("grant_types") or ["authorization_code"]
    redirect_uris = body.get("redirect_uris") or []
    permissions_raw = body.get("permissions")
    try:
        permissions = _normalize_permissions(permissions_raw if permissions_raw is not None else ["read"])
    except ValueError as exc:
        return _error(400, str(exc))
    now = _now_z()

    # Register in Cognito User Pool to get real OAuth client credentials
    cognito_result: Optional[Dict[str, Any]] = None
    try:
        cognito_result = _register_cognito_user_pool_client(
            service_name=service_name,
            redirect_uris=redirect_uris,
            grant_types=grant_types,
        )
        # Use the Cognito-generated client_id as the canonical identifier
        client_id = cognito_result["cognito_client_id"]
    except Exception as exc:
        logger.exception("Failed to register Cognito User Pool client")
        return _error(500, f"Failed to register Cognito OAuth client: {exc}")

    policy_id = f"{OAUTH_CLIENT_POLICY_PREFIX}{client_id}"

    item = {
        "policy_id": _serialize(policy_id),
        "record_type": _serialize("oauth_client"),
        "client_id": _serialize(client_id),
        "service_name": _serialize(service_name),
        "grant_types": _serialize(grant_types),
        "redirect_uris": _serialize(redirect_uris),
        "permissions": _serialize(permissions),
        "status": _serialize("active"),
        "created_at": _serialize(now),
        "updated_at": _serialize(now),
        "last_used_at": _serialize(""),
    }

    ddb = _get_ddb()
    try:
        existing = ddb.get_item(
            TableName=AUTH_TOKENS_TABLE,
            Key={"policy_id": _serialize(policy_id)},
        )
        if existing.get("Item"):
            # Idempotent: update mutable fields
            ddb.update_item(
                TableName=AUTH_TOKENS_TABLE,
                Key={"policy_id": _serialize(policy_id)},
                UpdateExpression="SET service_name = :sn, grant_types = :gt, redirect_uris = :ru, updated_at = :ua",
                ExpressionAttributeValues={
                    ":sn": _serialize(service_name),
                    ":gt": _serialize(grant_types),
                    ":ru": _serialize(redirect_uris),
                    ":ua": _serialize(now),
                },
            )
            payload = _build_oauth_client_payload(_deserialize(existing["Item"]))
            payload.update(service_name=service_name, grant_types=grant_types,
                           redirect_uris=redirect_uris, updated_at=now)
            return _response(200, {"success": True, "oauth_client": payload, "created": False})
        else:
            ddb.put_item(TableName=AUTH_TOKENS_TABLE, Item=item)
    except Exception as exc:
        logger.exception("Failed to create/update OAuth client")
        return _error(500, f"Failed to create/update OAuth client: {exc}")

    payload = _build_oauth_client_payload(_deserialize(item))
    # Include one-time Cognito credentials in the creation response
    if cognito_result:
        payload["cognito_client_id"] = cognito_result["cognito_client_id"]
        payload["cognito_client_secret"] = cognito_result["cognito_client_secret"]
        payload["oauth_endpoints"] = cognito_result["oauth_endpoints"]
    return _response(201, {"success": True, "oauth_client": payload, "created": True})


def _handle_oauth_client_usage(client_id: str) -> Dict[str, Any]:
    client_id = str(client_id or "").strip()
    if not client_id:
        return _error(400, "client_id is required")
    policy_id = f"{OAUTH_CLIENT_POLICY_PREFIX}{client_id}"
    now = _now_z()
    try:
        _get_ddb().update_item(
            TableName=AUTH_TOKENS_TABLE,
            Key={"policy_id": _serialize(policy_id)},
            UpdateExpression="SET last_used_at = :lu, updated_at = :ua",
            ExpressionAttributeValues={
                ":lu": _serialize(now),
                ":ua": _serialize(now),
            },
            ConditionExpression="attribute_exists(policy_id)",
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            return _error(404, f"OAuth client '{client_id}' not found")
        logger.exception("Failed to update OAuth client usage")
        return _error(500, f"Failed to update OAuth client usage: {exc}")
    except Exception as exc:
        logger.exception("Failed to update OAuth client usage")
        return _error(500, f"Failed to update OAuth client usage: {exc}")
    return _response(200, {"success": True, "client_id": client_id, "last_used_at": now})


def _handle_oauth_client_permissions_update(client_id: str, event: Dict[str, Any]) -> Dict[str, Any]:
    try:
        body = _json_body(event)
    except ValueError as exc:
        return _error(400, str(exc))
    try:
        permissions = _normalize_permissions(body.get("permissions"))
    except ValueError as exc:
        return _error(400, str(exc))
    policy_id = f"{OAUTH_CLIENT_POLICY_PREFIX}{client_id}"
    now = _now_z()
    try:
        _get_ddb().update_item(
            TableName=AUTH_TOKENS_TABLE,
            Key={"policy_id": _serialize(policy_id)},
            UpdateExpression="SET permissions = :p, updated_at = :ua",
            ExpressionAttributeValues={
                ":p": _serialize(permissions),
                ":ua": _serialize(now),
            },
            ConditionExpression="attribute_exists(policy_id)",
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            return _error(404, f"OAuth client '{client_id}' not found")
        logger.exception("Failed to update OAuth client permissions")
        return _error(500, f"Failed to update OAuth client permissions: {exc}")
    except Exception as exc:
        logger.exception("Failed to update OAuth client permissions")
        return _error(500, f"Failed to update OAuth client permissions: {exc}")
    return _response(200, {"success": True, "client_id": client_id, "permissions": permissions})


def _handle_oauth_client_delete(client_id: str) -> Dict[str, Any]:
    client_id = str(client_id or "").strip()
    if not client_id:
        return _error(400, "client_id is required")
    policy_id = f"{OAUTH_CLIENT_POLICY_PREFIX}{client_id}"
    ddb = _get_ddb()
    try:
        resp = ddb.get_item(
            TableName=AUTH_TOKENS_TABLE,
            Key={"policy_id": _serialize(policy_id)},
        )
        if not resp.get("Item"):
            return _error(404, f"OAuth client '{client_id}' not found")
        # Delete the Cognito User Pool client
        try:
            _get_cognito().delete_user_pool_client(
                UserPoolId=COGNITO_USER_POOL_ID,
                ClientId=client_id,
            )
        except ClientError as cog_exc:
            err_code = cog_exc.response.get("Error", {}).get("Code", "")
            if err_code not in ("ResourceNotFoundException", "InvalidParameterException"):
                logger.exception("Failed to delete Cognito User Pool client %s", client_id)
                return _error(500, f"Failed to delete Cognito client: {cog_exc}")
            # Not found or legacy client without valid Cognito ID — continue with DynamoDB cleanup
        # Delete the DynamoDB record
        ddb.delete_item(
            TableName=AUTH_TOKENS_TABLE,
            Key={"policy_id": _serialize(policy_id)},
        )
    except Exception as exc:
        logger.exception("Failed to delete OAuth client")
        return _error(500, f"Failed to delete OAuth client: {exc}")
    return _response(200, {"success": True, "client_id": client_id, "deleted": True})


def _load_terminal_cognito_credentials() -> Dict[str, str]:
    secret_id = str(TERMINAL_COGNITO_SECRET_ID or "").strip()
    if not secret_id:
        raise ValueError("TERMINAL_COGNITO_SECRET_ID is not configured")

    try:
        secret_value = _get_secretsmanager().get_secret_value(SecretId=secret_id)
    except (BotoCoreError, ClientError) as exc:
        raise RuntimeError(f"Failed to load terminal Cognito secret: {exc}") from exc

    raw = str(secret_value.get("SecretString") or "").strip()
    if not raw:
        raise ValueError("Terminal Cognito secret is empty")

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("Terminal Cognito secret must be JSON") from exc

    if not isinstance(parsed, dict):
        raise ValueError("Terminal Cognito secret must be a JSON object")

    username = str(parsed.get("username") or parsed.get("USERNAME") or "").strip()
    password = str(parsed.get("password") or parsed.get("PASSWORD") or "").strip()
    client_id = str(parsed.get("client_id") or parsed.get("COGNITO_CLIENT_ID") or COGNITO_CLIENT_ID or "").strip()
    auth_flow = str(parsed.get("auth_flow") or TERMINAL_COGNITO_AUTH_FLOW or "USER_PASSWORD_AUTH").strip()

    if not username or not password:
        raise ValueError("Terminal Cognito secret must include username and password")
    if not client_id:
        raise ValueError("COGNITO_CLIENT_ID is required for terminal Cognito authentication")

    return {
        "username": username,
        "password": password,
        "client_id": client_id,
        "auth_flow": auth_flow,
    }


def _normalize_terminal_target_origin(value: str) -> Optional[str]:
    raw = str(value or "").strip()
    if not raw:
        return None
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme != "https" or not parsed.netloc:
        return None
    return f"{parsed.scheme}://{parsed.netloc}"


def _cookie_header_line(name: str, value: str, path: str, max_age: int, *, http_only: bool) -> str:
    encoded = urllib.parse.quote(str(value or ""), safe="")
    parts = [
        f"{name}={encoded}",
        f"Path={path}",
        "Secure",
        "SameSite=Lax",
        f"Max-Age={max_age}",
    ]
    if http_only:
        parts.append("HttpOnly")
    return "; ".join(parts)


def _handle_auth_cognito_terminal_session(event: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    if not _has_managed_permission(claims or {}, "write"):
        return _error(
            403,
            "Managed token permission denied. Requires write or admin permission.",
            retryable=False,
        )

    try:
        body = _json_body(event)
    except ValueError as exc:
        return _error(400, str(exc), retryable=False)

    target_origin = _normalize_terminal_target_origin(
        str(body.get("target_origin") or TERMINAL_COGNITO_DEFAULT_ORIGIN)
    )
    if not target_origin:
        return _error(400, "target_origin must be a valid https origin", retryable=False)

    include_set_cookie_headers = bool(body.get("include_set_cookie_headers", True))
    include_tokens = bool(body.get("include_tokens", False))

    try:
        credentials = _load_terminal_cognito_credentials()
    except ValueError as exc:
        return _error(500, str(exc), retryable=False)
    except RuntimeError as exc:
        return _error(502, str(exc), retryable=True)

    cognito = _get_cognito()
    try:
        auth_resp = cognito.initiate_auth(
            AuthFlow=credentials["auth_flow"],
            AuthParameters={
                "USERNAME": credentials["username"],
                "PASSWORD": credentials["password"],
            },
            ClientId=credentials["client_id"],
        )
    except cognito.exceptions.NotAuthorizedException:
        return _error(401, "Terminal Cognito credentials rejected", retryable=False)
    except cognito.exceptions.UserNotConfirmedException:
        return _error(401, "Terminal Cognito user is not confirmed", retryable=False)
    except cognito.exceptions.PasswordResetRequiredException:
        return _error(401, "Terminal Cognito user must reset password", retryable=False)
    except (BotoCoreError, ClientError) as exc:
        return _error(502, f"Cognito initiate_auth failed: {exc}", retryable=True)

    auth_result = auth_resp.get("AuthenticationResult") or {}
    id_token = str(auth_result.get("IdToken") or "")
    access_token = str(auth_result.get("AccessToken") or "")
    refresh_token = str(auth_result.get("RefreshToken") or "")
    token_type = str(auth_result.get("TokenType") or "Bearer")
    expires_in = int(auth_result.get("ExpiresIn") or 3600)

    if not id_token:
        return _error(502, "Cognito response missing IdToken", retryable=True)

    issued_epoch_ms = int(time.time() * 1000)
    session_at = str(issued_epoch_ms)
    cookies: List[Dict[str, Any]] = [
        {
            "name": "enceladus_id_token",
            "value": id_token,
            "path": "/",
            "secure": True,
            "http_only": True,
            "same_site": "Lax",
            "max_age": expires_in,
        },
        {
            "name": "enceladus_session_at",
            "value": session_at,
            "path": "/enceladus",
            "secure": True,
            "http_only": False,
            "same_site": "Lax",
            "max_age": expires_in,
        },
    ]
    if refresh_token:
        cookies.append(
            {
                "name": "enceladus_refresh_token",
                "value": refresh_token,
                "path": "/",
                "secure": True,
                "http_only": True,
                "same_site": "Lax",
                "max_age": TERMINAL_COGNITO_REFRESH_MAX_AGE_SECONDS,
            }
        )

    # ENC-ISS-559: include_tokens=false must suppress token values everywhere
    # a token could leak — not just the dedicated "tokens" object below, but
    # also the cookie bundle (cookies / playwright_cookies / set_cookie_headers).
    # Only cookie entries that actually carry token material are redacted;
    # non-token cookies (e.g. the session timestamp) keep their real value.
    if not include_tokens:
        for c in cookies:
            if c["name"] in _COGNITO_TOKEN_COOKIE_NAMES:
                c["value"] = ""

    payload: Dict[str, Any] = {
        "success": True,
        "session": {
            "auth_flow": credentials["auth_flow"],
            "issued_at": _now_z(),
            "issued_epoch_ms": issued_epoch_ms,
            "expires_in": expires_in,
            "token_type": token_type,
            "target_origin": target_origin,
            "cookies": cookies,
            "playwright_cookies": [
                {
                    "name": c["name"],
                    "value": c["value"],
                    "url": target_origin,
                    "path": c["path"],
                    "secure": c["secure"],
                    "httpOnly": c["http_only"],
                    "sameSite": c["same_site"],
                }
                for c in cookies
            ],
        },
    }

    if include_set_cookie_headers:
        payload["session"]["set_cookie_headers"] = [
            _cookie_header_line(
                c["name"],
                c["value"],
                c["path"],
                int(c["max_age"]),
                http_only=bool(c["http_only"]),
            )
            for c in cookies
        ]

    if include_tokens:
        payload["session"]["tokens"] = {
            "id_token": id_token,
            "access_token": access_token,
            "refresh_token": refresh_token,
        }

    return _response(200, payload)


def _handle_health() -> Dict[str, Any]:
    """GET /api/v1/health — connection health check."""
    health: Dict[str, Any] = {}

    # DynamoDB - tracker table
    try:
        ddb = _get_ddb()
        ddb.describe_table(TableName=TRACKER_TABLE)
        health["dynamodb"] = "ok"
    except Exception as exc:
        health["dynamodb"] = f"unreachable: {exc}"

    # S3
    try:
        s3 = _get_s3()
        s3.head_bucket(Bucket=S3_BUCKET)
        health["s3"] = "ok"
    except Exception as exc:
        health["s3"] = f"unreachable: {exc}"

    # Governance hash
    try:
        gov_hash = _compute_governance_hash_local()
        health["governance_hash"] = gov_hash
    except Exception as exc:
        health["governance_hash"] = f"error: {exc}"

    # ENC-TSK-Q14 (O2.5/D9): feature-detectable tracker capability flags,
    # mirroring the mcp_server docstore_capabilities pattern (ENC-TSK-P73)
    # -- a caller checks this block instead of probing with a throwaway
    # mode=census / next_cursor call. Static (not registry-derived, unlike
    # docstore_capabilities) because these ship as one Q13/Q14 pair, not an
    # independently-togglable action registry. tools/enceladus-mcp-server's
    # connection_health() merges this whole /api/v1/health response
    # (_health_api_request()) as-is, so this key passes through
    # automatically with no server.py change; ELR reads /api/v1/health
    # directly and sees it the same way.
    health["tracker_capabilities"] = {
        "census": True,          # ENC-TSK-Q14: GET /{project}?mode=census
        "list_cursor_v2": True,  # ENC-TSK-Q13: value-based next_cursor codec
        "compact_context": True,  # ENC-TSK-Q47: GET /api/v1/coordination/context/compact
    }

    health["checked_at"] = _now_z()
    return _response(200, health)


# ---------------------------------------------------------------------------
# ENC-TSK-Q47 (ENC-FTR-147 / BRD DOC-412AB7081565 Phase 2): context.compact
# single assembler route.
# ---------------------------------------------------------------------------

_COMPACT_CONTEXT_MODES = frozenset(
    {"record", "issue", "task", "feature", "lesson", "project", "document", "topic"}
)
_COMPACT_CONTEXT_STR_PARAMS = (
    "mode", "record_id", "project_id", "document_id", "query", "anchor_record_id",
    "record_type", "governance_entity", "domain", "keyword", "title", "related", "section",
)
_COMPACT_CONTEXT_INT_PARAMS = (
    "top_n", "max_tokens", "history_limit", "page_size", "context_lines",
    "max_results", "max_excerpt_tokens",
)
_COMPACT_CONTEXT_BOOL_PARAMS = (
    "include_components", "include_architecture", "include_recent_history",
    "include_code_map", "include_related_documents", "include_governance",
    "include_below_threshold", "include_hybrid_retrieval",
)
_COMPACT_CONTEXT_SIGNAL_KEYS = {"vector": "v", "graph": "g", "keyword": "k"}


def _compact_context_parse_args(params: Dict[str, Any]) -> Tuple[Dict[str, Any], Optional[str]]:
    """Map query-string params to the get_compact_context argument set."""
    args: Dict[str, Any] = {}
    for key in _COMPACT_CONTEXT_STR_PARAMS:
        value = str(params.get(key) or "").strip()
        if value:
            args[key] = value
    for key in _COMPACT_CONTEXT_INT_PARAMS:
        raw = params.get(key)
        if raw in (None, ""):
            continue
        try:
            args[key] = int(str(raw).strip())
        except ValueError:
            return args, f"Query parameter '{key}' must be an integer."
    for key in _COMPACT_CONTEXT_BOOL_PARAMS:
        raw = params.get(key)
        if raw in (None, ""):
            continue
        token = str(raw).strip().lower()
        if token in ("true", "1", "yes"):
            args[key] = True
        elif token in ("false", "0", "no"):
            args[key] = False
        else:
            return args, f"Query parameter '{key}' must be true or false."
    domains = str(params.get("domains") or "").strip()
    if domains:
        args["domains"] = [d.strip() for d in domains.split(",") if d.strip()]
    return args, None


def _compact_context_json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")


def _compact_context_round(value: Any, places: int) -> Any:
    try:
        return round(float(value), places)
    except (TypeError, ValueError):
        return None


def _build_compact_context_digest(
    composed: Dict[str, Any],
    args: Dict[str, Any],
    *,
    hybrid_raw: Optional[Dict[str, Any]],
    wall_ms: int,
    governance_hash: str = "",
) -> Dict[str, Any]:
    """Project the composer payload onto the elr.compact_context_digest schema (BRD 7.3).

    Pure: copies values from the composer output (``nodes[*]._final_rank`` etc.)
    and never recomputes a score or re-sorts, so ``ranking`` is the composer's
    ``hybrid_retrieval.nodes`` order verbatim (BRD FR-13 / M-1).
    """
    context = composed.get("result") if isinstance(composed.get("result"), dict) else {}
    hybrid = context.get("hybrid_retrieval") if isinstance(context.get("hybrid_retrieval"), dict) else None
    raw = hybrid_raw if isinstance(hybrid_raw, dict) else {}

    ranking: List[List[Any]] = []
    if hybrid:
        for node in hybrid.get("nodes") or []:
            if not isinstance(node, dict):
                continue
            rid = str(node.get("record_id") or node.get("id") or "")
            rtype = str(node.get("record_type") or "")
            if not rtype and rid.count("-") >= 2:
                rtype = rid.split("-")[1].lower()
            per_signal = node.get("_per_signal_ranks") if isinstance(node.get("_per_signal_ranks"), dict) else {}
            signal_row = {
                short: per_signal[long]
                for long, short in _COMPACT_CONTEXT_SIGNAL_KEYS.items()
                if per_signal.get(long) is not None
            }
            ranking.append([
                rid[:16],
                rtype,
                node.get("_final_rank"),
                node.get("_fused_rank"),
                _compact_context_round(node.get("_fused_score"), 6),
                _compact_context_round(node.get("_final_score"), 6),
                signal_row,
                node.get("_corroboration_count"),
                _compact_context_round(node.get("_b_corr"), 3),
                bool(node.get("_below_t3")),
                " ".join(str(node.get("title") or "").split())[:64],
            ])

    retrieval: Dict[str, Any] = {}
    if hybrid:
        availability = hybrid.get("signal_availability") if isinstance(hybrid.get("signal_availability"), dict) else {}
        candidates = {"vector": 0, "graph": 0, "keyword": 0}
        match = re.search(
            r"vector=(\d+), graph=(\d+), keyword=(\d+)", str(hybrid.get("summary") or "")
        )
        if match:
            candidates = {
                "vector": int(match.group(1)),
                "graph": int(match.group(2)),
                "keyword": int(match.group(3)),
            }
        pathway = raw.get("pathway") if isinstance(raw.get("pathway"), dict) else {}
        retrieval = {
            "rrf_k": hybrid.get("rrf_k"),
            "fsrs_t3_threshold": hybrid.get("fsrs_t3_threshold"),
            "include_below_threshold": hybrid.get("include_below_threshold"),
            "weber_k": raw.get("corroboration_weber_k"),
            "graph_algorithm": hybrid.get("graph_algorithm"),
            "signals_present": sorted(k for k, v in availability.items() if v),
            "signals_absent": {k: "unavailable" for k, v in sorted(availability.items()) if not v},
            "candidates": candidates,
            "embedding_coverage_sample": hybrid.get("embedding_coverage_sample") or {},
            "intent_signature": pathway.get("intent_signature"),
            "wave_id": pathway.get("wave_id"),
            "pathway_edge_count": pathway.get("edge_count"),
            "query_source": hybrid.get("query_source"),
        }

    sections_summary = {
        name: {
            "bytes": len(_compact_context_json_bytes(body)),
            "sha256": hashlib.sha256(_compact_context_json_bytes(body)).hexdigest(),
        }
        for name, body in context.items()
    }
    warnings = [str(w) for w in (composed.get("warnings") or [])]
    anchor = str(args.get("anchor_record_id") or args.get("record_id") or args.get("document_id") or "")
    return {
        "success": True,
        "schema": "elr.compact_context_digest",
        "operation": "context.compact",
        "header": {
            "run_id": uuid.uuid4().hex[:12],
            "mode": composed.get("mode") or args.get("mode"),
            "anchor": anchor,
            "query_head": str((hybrid or {}).get("query_head") or args.get("query") or "")[:120],
            "governance_hash": governance_hash,
            "partial": bool(composed.get("partial")),
            "truncated": False,
            "wall_ms": wall_ms,
            "server_duration_ms": (hybrid or {}).get("duration_ms"),
        },
        "retrieval": retrieval,
        "ranking": ranking,
        "sections_summary": sections_summary,
        "warnings": warnings,
    }


def _handle_context_compact(event: Dict[str, Any]) -> Dict[str, Any]:
    """GET /api/v1/coordination/context/compact (ENC-TSK-Q47, BRD Phase 2).

    Single assembler: runs the SAME composer the MCP ``get_compact_context``
    meta-tool uses (tools/enceladus-mcp-server/mcp_server/tools/context.py,
    loaded via _load_mcp_server_module -- coordination_api already packages
    server.py + mcp_server/) and returns the elr.compact_context_digest
    projection. ``fields=digest`` (default) returns the digest only;
    ``fields=full`` adds ``sections`` (the composer's context map, verbatim)
    plus ``underlying_calls``/``metadata`` so thin clients can reconstruct the
    legacy MCP response. Auth is enforced by the shared gate in lambda_handler.
    """
    params = event.get("queryStringParameters") or {}
    fields = str(params.get("fields") or "digest").strip().lower()
    if fields not in ("digest", "full"):
        return _error(400, "Query parameter 'fields' must be 'digest' or 'full'.", code="VALIDATION_ERROR")

    args, parse_err = _compact_context_parse_args(params)
    if parse_err:
        return _error(400, parse_err, code="VALIDATION_ERROR")

    mode = args.get("mode", "").lower() if args.get("mode") else ""
    if mode and mode not in _COMPACT_CONTEXT_MODES:
        return _error(
            400,
            f"Unknown context mode '{mode}'. Valid modes: {', '.join(sorted(_COMPACT_CONTEXT_MODES))}.",
            code="VALIDATION_ERROR",
        )
    if mode:
        args["mode"] = mode

    hybrid_capture: Dict[str, Any] = {}
    composer_args = dict(args)
    composer_args["_hybrid_capture"] = hybrid_capture
    started = time.monotonic()
    try:
        module = _load_mcp_server_module()
        composer = getattr(module, "get_compact_context_meta")
        result = _run_async(composer(composer_args))
        text = "".join(getattr(item, "text", "") for item in result)
        composed = json.loads(text)
    except Exception as exc:
        logger.exception("[ERROR] context.compact composer failed")
        return _error(502, f"Compact context composer failed: {exc}", code="UPSTREAM_ERROR")
    wall_ms = int((time.monotonic() - started) * 1000)

    if not isinstance(composed, dict) or composed.get("success") is False:
        err = (composed or {}).get("error") if isinstance(composed, dict) else None
        err = err if isinstance(err, dict) else {}
        code = str(err.get("code") or "").lower()
        message = str(err.get("message") or "Compact context composition failed.")
        if code in ("invalid_input", "unknown_mode"):
            return _error(400, message, code="VALIDATION_ERROR")
        if code == "boundary_denied":
            return _error(403, message, code="PERMISSION_DENIED")
        return _error(502, message, code="UPSTREAM_ERROR", details=err.get("details"))

    governance_hash = ""
    try:
        governance_hash = _compute_governance_hash_local()
    except Exception:
        governance_hash = ""

    digest = _build_compact_context_digest(
        composed, args, hybrid_raw=hybrid_capture, wall_ms=wall_ms, governance_hash=governance_hash
    )
    digest["fields"] = fields
    if fields == "full":
        digest["sections"] = composed.get("result") or {}
        digest["underlying_calls"] = composed.get("underlying_calls") or []
        digest["metadata"] = composed.get("metadata") or {}
    return _response(200, digest)


# ---------------------------------------------------------------------------
# Chat message handler (ENC-FTR-018)
# ---------------------------------------------------------------------------


def _handle_chat_message(
    event: Dict[str, Any], session_id: str, claims: Dict[str, Any]
) -> Dict[str, Any]:
    """POST /api/v1/coordination/sessions/{sessionId}/message

    Translates a chat-style message into a coordination request with
    skip_debounce=true for immediate dispatch.
    """
    try:
        raw_body = event.get("body") or "{}"
        body = json.loads(raw_body) if isinstance(raw_body, str) else raw_body
    except (json.JSONDecodeError, TypeError):
        return _error(400, "Invalid JSON body")

    message = (body.get("message") or "").strip()
    if not message:
        return _error(400, "Missing required field: message")

    project_id = (body.get("project_id") or "").strip()
    if not project_id:
        return _error(400, "Missing required field: project_id")

    provider = (body.get("provider") or "openai_codex").strip()

    # Map provider to execution_mode
    execution_mode_map = {
        "openai_codex": "codex_full_auto",
        "claude_agent_sdk": "claude_agent_sdk",
    }
    execution_mode = execution_mode_map.get(provider, "codex_full_auto")

    # Build a synthetic create-request body
    create_body = {
        "project_id": project_id,
        "initiative_title": message[:100],
        "outcomes": ["Complete the requested task"],
        "execution_mode": execution_mode,
        "provider_session": {
            "session_id": session_id,
            "thread_id": session_id,
        },
        "skip_debounce": True,
    }

    # Build synthetic event for _handle_create_request
    synthetic_event = {
        "requestContext": event.get("requestContext", {}),
        "headers": event.get("headers", {}),
        "cookies": event.get("cookies", []),
        "body": json.dumps(create_body),
    }

    return _handle_create_request(synthetic_event, claims)


# ---------------------------------------------------------------------------
# ENC-FTR-084 Phase 1 / ENC-TSK-I93: session-init intent classifier
# ---------------------------------------------------------------------------


def _handle_session_init_classify_intent(
    event: Dict[str, Any], claims: Dict[str, Any]
) -> Dict[str, Any]:
    """POST /api/v1/coordination/session-init/classify-intent (ENC-FTR-084 Ph1).

    Accepts the first-turn request text + session metadata and returns the
    predicted_entelechy {node_ids, confidence} via Titan V2 nearest-neighbor
    inference. Honors applied_entelechy_override (override wins; the classifier
    prediction is still computed and logged). Inference-only: no governed
    mutation, no training, no weight writes.
    """
    try:
        raw_body = event.get("body") or "{}"
        body = json.loads(raw_body) if isinstance(raw_body, str) else raw_body
    except (json.JSONDecodeError, TypeError):
        return _error(400, "Invalid JSON body")
    if not isinstance(body, dict):
        return _error(400, "Request body must be a JSON object")

    first_turn_text = str(body.get("first_turn_text") or body.get("request_text") or "").strip()
    if not first_turn_text:
        return _error(400, "Missing required field: first_turn_text")

    session_metadata = body.get("session_metadata")
    if session_metadata is not None and not isinstance(session_metadata, dict):
        return _error(400, "'session_metadata' must be an object when provided")

    project_id = str(body.get("project_id") or "enceladus").strip() or "enceladus"
    top_k = body.get("top_k", _intent_classifier.DEFAULT_TOP_K)

    try:
        result = _intent_classifier.classify_session_intent(
            first_turn_text,
            session_metadata or {},
            applied_entelechy_override=body.get("applied_entelechy_override"),
            top_k=top_k,
            project_id=project_id,
        )
    except Exception as exc:  # noqa: BLE001 — inference must never 500 session-init
        logger.exception("session-init classify-intent failed")
        return _error(500, f"Intent classification failed: {exc}")

    return _response(200, {"success": True, **result})


def _handle_session_init_intent_drift(
    event: Dict[str, Any], claims: Dict[str, Any]
) -> Dict[str, Any]:
    """POST /api/v1/coordination/session-init/intent-centroid-drift (ENC-FTR-084 Ph1, AC-3).

    Computes the rolling intent vector for a wave (mean of the supplied FTR-089
    embeddings for dispatched records), derives the scalar intent_centroid_drift
    against the previous wave centroid, and best-effort persists that new nullable
    column into enceladus-drift-telemetry alongside the FTR-087 d_centroid field.
    """
    try:
        raw_body = event.get("body") or "{}"
        body = json.loads(raw_body) if isinstance(raw_body, str) else raw_body
    except (json.JSONDecodeError, TypeError):
        return _error(400, "Invalid JSON body")
    if not isinstance(body, dict):
        return _error(400, "Request body must be a JSON object")

    wave_id = str(body.get("wave_id") or "").strip()
    if not wave_id:
        return _error(400, "Missing required field: wave_id")

    embeddings = body.get("embeddings") or body.get("dispatched_record_embeddings") or []
    if not isinstance(embeddings, list):
        return _error(400, "'embeddings' must be a list of embedding vectors")

    previous_centroid = body.get("previous_centroid")
    if previous_centroid is not None and not isinstance(previous_centroid, list):
        return _error(400, "'previous_centroid' must be a list when provided")

    persist = body.get("persist", True)

    try:
        centroid = _intent_drift.compute_intent_centroid(embeddings)
        drift = _intent_drift.compute_intent_centroid_drift(previous_centroid, centroid)
    except Exception as exc:  # noqa: BLE001
        logger.exception("intent-centroid-drift computation failed")
        return _error(500, f"Centroid drift computation failed: {exc}")

    persistence: Dict[str, Any] = {"persisted": False, "reason": "persist_disabled"}
    if persist:
        now_iso = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        persistence = _intent_drift.persist_intent_centroid_drift(
            wave_id,
            drift,
            now_iso=now_iso,
            table_name=DRIFT_TELEMETRY_TABLE or None,
            ddb=_get_ddb(),
        )

    return _response(
        200,
        {
            "success": True,
            "wave_id": wave_id,
            "intent_centroid_dim": len(centroid) if centroid else 0,
            "intent_centroid_drift": drift,
            "record_count": len([e for e in embeddings if isinstance(e, (list, tuple)) and e]),
            "persistence": persistence,
        },
    )


def _handle_agent_session_idle_sweep(event: Dict[str, Any]) -> Dict[str, Any]:
    """Scheduled backstop reaper for abandoned agent sessions (ENC-TSK-I71 / ENC-FTR-117 AC#8).

    Backported to v4 by ENC-TSK-J91 (ENC-ISS-441 Ph1). Invoked by the
    AgentSessionIdleSweepSchedule EventBridge rule, NOT an HTTP route — there is no API
    Gateway envelope, auth, or claims on this path. Flips sessions left in a live status
    (allocated/claimed) past the configured idle threshold to 'retired' via the append-only
    conditional update in agent_id_alloc.sweep_idle_sessions (NOT a delete; NOT native
    DynamoDB TTL). On v4 the idle reference prefers last_activity_at (ENC-TSK-J71/J83
    heartbeat) over claimed_at/created_at. Returns a plain summary dict for CloudWatch.
    """
    if not AGENT_SESSIONS_IDLE_SWEEP_ENABLED:
        logger.info("[INFO] idle-sweep skipped — AGENT_SESSIONS_IDLE_SWEEP_ENABLED is false")
        return {"enabled": False, "reason": "disabled", "retired_count": 0}
    # The schedule delivers the rule's Input JSON verbatim; allow an optional per-invoke
    # threshold/dry_run override, else fall back to the configured default.
    raw_threshold = event.get("idle_threshold_seconds")
    sweep_kwargs: Dict[str, Any] = {"dry_run": bool(event.get("dry_run", False))}
    if raw_threshold is not None:
        try:
            sweep_kwargs["idle_threshold_seconds"] = int(raw_threshold)
        except (TypeError, ValueError):
            return {
                "enabled": True,
                "error": "idle_threshold_seconds must be an integer",
                "retired_count": 0,
            }
    try:
        summary = _agent_id_alloc.sweep_idle_sessions(**sweep_kwargs)
    except ValueError as exc:
        return {"enabled": True, "error": str(exc), "retired_count": 0}
    except (BotoCoreError, ClientError) as exc:
        logger.exception("[ERROR] idle-sweep DynamoDB failure: %s", exc)
        return {"enabled": True, "error": "DynamoDB error during idle-sweep", "retired_count": 0}
    logger.info("[SUCCESS] idle-sweep retired %d session(s)", summary.get("retired_count", 0))
    return summary


def _handle_agent_session_unclaim_sweep(event: Dict[str, Any]) -> Dict[str, Any]:
    """Scheduled ghost-registration reaper (ENC-ISS-441 / ENC-TSK-J94).

    Invoked by the AgentSessionUnclaimSweepSchedule EventBridge rule (rate(10 minutes)),
    NOT an HTTP route — no API Gateway envelope, auth, or claims on this path. Flips
    'allocated' sessions never claimed within AGENT_SESSIONS_UNCLAIM_TTL_MINUTES of
    created_at to 'retired' via the append-only conditional update in
    agent_id_alloc.sweep_unclaimed_sessions, revoking any bound SCI. Returns a plain
    summary dict for CloudWatch.
    """
    if not AGENT_SESSIONS_UNCLAIM_SWEEP_ENABLED:
        logger.info(
            "[INFO] unclaim-sweep skipped — AGENT_SESSIONS_UNCLAIM_SWEEP_ENABLED is false"
        )
        return {"enabled": False, "reason": "disabled", "retired_count": 0}
    raw_ttl = event.get("unclaim_ttl_minutes")
    sweep_kwargs: Dict[str, Any] = {"dry_run": bool(event.get("dry_run", False))}
    if raw_ttl is not None:
        try:
            sweep_kwargs["unclaim_ttl_minutes"] = int(raw_ttl)
        except (TypeError, ValueError):
            return {
                "enabled": True,
                "error": "unclaim_ttl_minutes must be an integer",
                "retired_count": 0,
            }
    try:
        summary = _agent_id_alloc.sweep_unclaimed_sessions(**sweep_kwargs)
    except ValueError as exc:
        return {"enabled": True, "error": str(exc), "retired_count": 0}
    except (BotoCoreError, ClientError) as exc:
        logger.exception("[ERROR] unclaim-sweep DynamoDB failure: %s", exc)
        return {"enabled": True, "error": "DynamoDB error during unclaim-sweep", "retired_count": 0}
    logger.info(
        "[SUCCESS] unclaim-sweep retired %d session(s), revoked %d SCI(s)",
        summary.get("retired_count", 0),
        summary.get("revoked_sci_count", 0),
    )
    return summary


def _intent_training_s3_get(key: str) -> str:
    bucket = _intent_training.INTENT_TRAINING_BUCKET
    if not bucket:
        raise RuntimeError("INTENT_TRAINING_BUCKET not configured")
    # DVP-TSK-B32 (isolation W4j): through content_store; reads stay on INTENT_TRAINING_BUCKET until the delta.
    return _intent_training.store_get_text(key, _get_s3())


def _intent_training_s3_put(key: str, body: str) -> None:
    bucket = _intent_training.INTENT_TRAINING_BUCKET
    if not bucket:
        raise RuntimeError("INTENT_TRAINING_BUCKET not configured")
    # DVP-TSK-B32: dual mode writes the per-environment content bucket, then INTENT_TRAINING_BUCKET.
    _intent_training.store_put_text(key, body, _get_s3())


def _build_training_rank_fn(labels: List[Dict[str, Any]]):
    """Build a rank_fn that NN-searches a corpus derived from labeled embeddings."""
    corpus: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for row in labels:
        emb = row.get("embedding")
        if not isinstance(emb, list):
            continue
        for rid in row.get("label_node_ids") or []:
            rid_s = str(rid).strip()
            if rid_s and rid_s not in seen:
                corpus.append({"record_id": rid_s, "embedding": emb})
                seen.add(rid_s)

    def _rank(row: Dict[str, Any]) -> List[str]:
        emb = row.get("embedding")
        if not isinstance(emb, list) or not corpus:
            return list(row.get("label_node_ids") or [])[:1]
        neighbors = _intent_classifier.rank_neighbors(emb, corpus, top_k=5)
        boosted = _intent_training.apply_record_boosts_to_neighbors(
            [{"record_id": n["record_id"], "score": n["score"]} for n in neighbors],
            row.get("record_boosts") or {},
        )
        return [str(n.get("record_id") or "") for n in boosted if n.get("record_id")]

    return _rank


def _hydrate_label_embeddings(labels: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for row in labels:
        item = dict(row)
        if not isinstance(item.get("embedding"), list) and item.get("first_turn_text"):
            item["embedding"] = _intent_classifier.embed_query_text(item["first_turn_text"])
        out.append(item)
    return out


def _handle_intent_classifier_training(event: Dict[str, Any]) -> Dict[str, Any]:
    """Scheduled intent-classifier training (ENC-TSK-K02 / FTR-084 Ph2)."""
    dry_run = bool(event.get("dry_run", False))
    if _intent_training.is_training_hard_disabled():
        logger.info("[INFO] intent training skipped — TRAINING_HARD_DISABLED")
        return {
            "enabled": False,
            "reason": "TRAINING_HARD_DISABLED",
            "cost_preflight_monthly_usd": _intent_training.COST_PREFLIGHT_MONTHLY_USD,
        }
    try:
        labels_raw = _intent_training_s3_get(
            _intent_training._prefix_key(_intent_training.LABELS_SUFFIX)
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("intent training: labels unavailable: %s", exc)
        return {"enabled": True, "trained": False, "reason": "labels_unavailable"}
    labels = _hydrate_label_embeddings(_intent_training.parse_labels_jsonl(labels_raw))
    rank_fn = _build_training_rank_fn(labels)
    return _intent_training.run_training_cycle(
        get_object=_intent_training_s3_get,
        put_object=_intent_training_s3_put,
        rank_fn=rank_fn,
        dry_run=dry_run,
        labels=labels,
    )


def _handle_intent_classifier_training_rollback(event: Dict[str, Any]) -> Dict[str, Any]:
    """One-call rollback for versioned intent training weights (ENC-TSK-K02)."""
    version_id = str(event.get("version_id") or "").strip() or None
    return _intent_training.run_rollback(
        get_object=_intent_training_s3_get,
        put_object=_intent_training_s3_put,
        requested_version_id=version_id,
    )


# ---------------------------------------------------------------------------
# Main Lambda handler
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# DVP-TSK-A23 (DVP-PLN-013 E4-W3.9, E4-R28..R32): escalation web push.
#
# ENC-TSK-Q83 notify v2 (contracts/notify/v2): per-device subscriptions stored
# as PUSHDEV#<principal>/<device_id>. Routes (/api/v1/coordination/notifications/...):
# vapid-public-key, subscribe, devices, devices/{id}[/preferences|/test], all
# restricted to a human Cognito principal on the escalation approver allow-list.
# The SNS-fed sender renders one push per opted-in approver DEVICE per NEW
# escalation, honoring that device's preferences.
# Publish/send failures never fail the escalation request (J72 s5.8): the
# whole SNS handler swallows and logs.
# ---------------------------------------------------------------------------
# ENC-TSK-Q83: notify v2 implementation lives in notify_v2.py (router hooks below).


def lambda_handler(event: Dict[str, Any], _context: Any) -> Dict[str, Any]:
    # --- DVP-TSK-A23: SNS-fed escalation push sender (never raises, J72 s5.8) ---
    _records = event.get("Records") if isinstance(event, dict) else None
    if isinstance(_records, list) and _records and isinstance(_records[0], dict) \
            and _records[0].get("EventSource") == "aws:sns":
        return notify_v2.handle_escalation_push_sns(sys.modules[__name__], event)

    # --- v0.3: EventBridge callback ingestion ---
    # EventBridge events have 'source' and 'detail-type' at top level.
    event_source = event.get("source") or ""
    detail_type = event.get("detail-type") or ""
    if (
        event_source == CALLBACK_EVENT_SOURCE
        and detail_type == CALLBACK_EVENT_DETAIL_TYPE
    ):
        logger.info("[INFO] EventBridge callback event received")
        return _handle_eventbridge_callback(event)

    # --- ENC-TSK-I71: scheduled agent-session idle-sweep (ENC-FTR-117 AC#8) ---
    # The AgentSessionIdleSweepSchedule rule delivers its Input JSON verbatim as the event.
    if event.get("action") == "agent_session_idle_sweep":
        logger.info("[INFO] Scheduled agent-session idle-sweep invoked")
        return _handle_agent_session_idle_sweep(event)

    # --- ENC-TSK-G19: Anthropic batch status poller (60s via rate(1 minute) rule) ---
    if event.get("action") == "coordination_batch_poll":
        logger.info("[INFO] Scheduled Anthropic batch poller invoked")
        # ENC-FTR-154 / ENC-TSK-T48: governed pings ride the same clock. The ping check runs
        # first and never raises, so neither side can stop the other: a ping failure cannot
        # affect the batch poll, and a batch poll failure (which still propagates as before)
        # happens after the pings were already checked.
        ping_result = pings.run_isolated(sys.modules[__name__])
        response = _handle_coordination_batch_poll(event)
        if isinstance(response, dict) and ping_result.get("error"):
            logger.warning("[WARN] ping check error isolated from batch poll: %s", ping_result["error"])
        return response

    # --- ENC-ISS-441 / ENC-TSK-J94: scheduled unclaim TTL sweep (ghost registrations) ---
    # The AgentSessionUnclaimSweepSchedule rule delivers its Input JSON verbatim as the event.
    if event.get("action") == "agent_session_unclaim_sweep":
        logger.info("[INFO] Scheduled agent-session unclaim-sweep invoked")
        return _handle_agent_session_unclaim_sweep(event)

    if event.get("action") == "agent_session_checkout_release_backfill":
        logger.info("[INFO] Agent-session checkout-release backfill invoked")
        return _handle_agent_session_checkout_release_backfill(event)

    # --- ENC-TSK-K02 / FTR-084 Ph2: weekly intent-classifier training ---
    if event.get("action") == "intent_classifier_training":
        logger.info("[INFO] Scheduled intent-classifier training invoked")
        return _handle_intent_classifier_training(event)

    if event.get("action") == "intent_classifier_training_rollback":
        logger.info("[INFO] Intent-classifier training rollback invoked")
        return _handle_intent_classifier_training_rollback(event)

    # --- v0.3: SQS callback ingestion ---
    # SQS events have 'Records' with 'eventSource' = 'aws:sqs'.
    records = event.get("Records")
    if isinstance(records, list) and records:
        first_source = (records[0].get("eventSource") or "")
        if first_source == "aws:sqs":
            logger.info("[INFO] SQS callback batch received (%d records)", len(records))
            return _handle_sqs_callback(event)

    # --- Standard API Gateway HTTP routing ---
    method, path = _path_method(event)
    _request_cors["origin"] = _hub_cors_origin(event, path)

    if method == "OPTIONS":
        return _response(200, {"success": True})

    logger.info("[INFO] route method=%s path=%s", method, path)

    # GET /api/v1/coordination/capabilities is intentionally public.
    if method == "GET" and path == "/api/v1/coordination/capabilities":
        return _handle_capabilities()

    # GET /api/v1/health is intentionally public.
    if method == "GET" and path == "/api/v1/health":
        return _handle_health()

    # POST /api/v1/coordination/requests/{requestId}/callback
    # Callback auth is enforced via per-request callback token.
    match_callback = re.fullmatch(r"/api/v1/coordination/requests/([A-Za-z0-9\-]+)/callback", path)
    if method == "POST" and match_callback:
        request_id = match_callback.group(1)
        return _handle_callback(event, request_id)

    # POST /api/v1/coordination/requests/{requestId}/batch-results
    # Auth is enforced via per-request callback token.
    match_batch_results = re.fullmatch(
        r"/api/v1/coordination/requests/([A-Za-z0-9\-]+)/batch-results",
        path,
    )
    if method == "POST" and match_batch_results:
        request_id = match_batch_results.group(1)
        return _handle_anthropic_batch_results_callback(event, request_id)

    # POST /api/v1/cursor/webhook  (ADE Component C)
    # Authenticated via Cursor HMAC-SHA256 signature over the raw body (verified
    # inside _handle_cursor_webhook), NOT Cognito/internal key — so it is matched
    # before the generic auth gate below.
    if method == "POST" and path.endswith("/api/v1/cursor/webhook"):
        return _handle_cursor_webhook(event)

    # DVP-TSK-A17 (E4-R14): hub token exchange. Public route; the credential is the
    # allow-listed issuer's ID token in the body (verified inside the handler).
    if method == "POST" and path == "/api/v1/coordination/hub/exchange":
        return _handle_hub_exchange(event)

    # Auth all other routes.
    claims, auth_err = _authenticate(event)
    if auth_err:
        return auth_err

    # ENC-TSK-U15: every cookie-authenticated write is checked here, before any route. The escalation
    # decide routes keep their own stricter guard below (_decision_request_guard), which also logs.
    if not _ESCALATION_DECIDE_PATH_RE.fullmatch(path or ""):
        refusal = _cookie_write_refusal(event, claims or {})
        if refusal is not None:
            return refusal

    # --- Phase 2b: Governance routes (auth required) ---

    # GET /api/v1/coordination/context/compact (ENC-TSK-Q47): single assembler
    # for MCP get_compact_context / ELR / PWA; same auth gate as other reads.
    if method == "GET" and path == "/api/v1/coordination/context/compact":
        return _handle_context_compact(event)

    # GET /api/v1/governance/hash
    if method == "GET" and path == "/api/v1/governance/hash":
        return _handle_governance_hash()

    # GET /api/v1/governance/dictionary
    if method == "GET" and path == "/api/v1/governance/dictionary":
        return _handle_governance_dictionary(event)

    # GET /api/v1/coordination/tracker/creation_rules (ENC-TSK-M66: type-keyed
    # pre-creation contract surface, dictionary-derived, no record_id required).
    # NOTE: the public /api/v1/tracker/* prefix is CloudFront-routed to the
    # tracker query API, NOT this Lambda -- the reachable path is under the
    # /api/v1/coordination prefix (COORDINATION_API_BASE + /tracker/creation_rules,
    # matching how the MCP server's _coordination_api_request builds URLs).
    # The bare /api/v1/tracker/... form is kept for direct API Gateway callers.
    if method == "GET" and path in (
        "/api/v1/coordination/tracker/creation_rules",
        "/api/v1/tracker/creation_rules",
    ):
        return _handle_tracker_creation_rules(event)

    # GET/PUT /api/v1/governance/{file_name...}  (ENC-FTR-040: GET added for MCP server)
    match_gov_file = re.fullmatch(r"/api/v1/governance/(.+)", path)
    if method == "GET" and match_gov_file:
        return _handle_governance_get(event)
    if method == "PUT" and match_gov_file:
        return _handle_governance_update(event)

    # --- ENC-FTR-041: Component Registry routes (auth required) ---

    # GET /api/v1/coordination/components
    if method == "GET" and path == "/api/v1/coordination/components":
        return _handle_components_list(event)

    # POST /api/v1/coordination/components
    if method == "POST" and path == "/api/v1/coordination/components":
        return _handle_components_create(event, claims or {})

    # POST /api/v1/coordination/components/propose (ENC-FTR-076 / ENC-TSK-E08)
    # Registered BEFORE the generic /components/{id} matcher so 'propose' is not
    # mis-routed to _handle_components_get.
    if method == "POST" and path == "/api/v1/coordination/components/propose":
        return _handle_components_propose(event, claims or {})

    # POST /api/v1/coordination/components/{componentId}/approve|reject (ENC-FTR-076 / ENC-TSK-E09)
    # Registered BEFORE the generic /{componentId} matcher.
    match_comp_decision = re.fullmatch(
        r"/api/v1/coordination/components/([A-Za-z0-9_\-]+)/(approve|reject)", path
    )
    if method == "POST" and match_comp_decision:
        comp_id = match_comp_decision.group(1)
        decision = match_comp_decision.group(2)
        if decision == "approve":
            return _handle_components_approve(comp_id, event, claims or {})
        return _handle_components_reject(comp_id, event, claims or {})

    # POST /api/v1/coordination/lesson-candidates/{documentId}/approve|reject
    # (ENC-TSK-J46 / ENC-FTR-096 Ph2). Cognito-gated inside the handlers.
    match_candidate_decision = re.fullmatch(
        r"/api/v1/coordination/lesson-candidates/([A-Za-z0-9_\-]+)/(approve|reject)", path
    )
    if method == "POST" and match_candidate_decision:
        candidate_doc_id = match_candidate_decision.group(1)
        decision = match_candidate_decision.group(2)
        if decision == "approve":
            return _handle_lesson_candidate_approve(candidate_doc_id, event, claims or {})
        return _handle_lesson_candidate_reject(candidate_doc_id, event, claims or {})

    # ENC-FTR-121 Ph4 (ENC-TSK-J71): session-scoped escalation event polling —
    # the AGENT side of the loop (approval stays Cognito-only).
    if method == "GET" and path == "/api/v1/coordination/escalations/watch":
        return _handle_escalation_watch(event, claims or {})

    # DVP-TSK-A23 (E4-R29..R32): escalation web push — approver-only notification routes.
    # ENC-TSK-R82-0A (ENC-FTR-150 AC-4): service-credential anomaly push (sns-anomaly-responder).
    # ENC-FTR-154 / ENC-TSK-T49: governed pings (arm, list, fire, cancel). Agents via the MCP server's
    # service credential or io in the PWA; no escalation or gate card is ever created.
    if path == pings.PATH_PREFIX or path.startswith(pings.PATH_PREFIX + "/"):
        return pings.handle(sys.modules[__name__], method, path, event, claims or {})
    if method == "POST" and path == "/api/v1/coordination/notifications/anomaly":
        return notify_v2.handle_anomaly_push(sys.modules[__name__], event, claims or {})
    if path.startswith("/api/v1/coordination/notifications/"):
        return notify_v2.handle(sys.modules[__name__], method, path, event, claims or {})

    # ENC-FTR-121 Ph3 (ENC-TSK-J70): Escalations — io approval queue + decisions
    # (DOC-5B888FCA43B8 §5.7). Cognito-gated inside the handlers; no agent path.
    if method == "GET" and path == "/api/v1/coordination/escalations":
        return _handle_escalations_feed(event, claims or {})

    # ENC-TSK-M27 (ENC-FTR-130): io-queue completeness — paused prod
    # Environment approvals + stale-checkout locks. Read-only, Cognito-gated.
    if method == "GET" and path == "/api/v1/coordination/queue/paused-approvals":
        return _handle_queue_paused_approvals(event, claims or {})
    if method == "GET" and path == "/api/v1/coordination/queue/stale-locks":
        return _handle_queue_stale_locks(event, claims or {})
    match_escalation_decision = _ESCALATION_DECIDE_PATH_RE.fullmatch(path)
    if method == "POST" and match_escalation_decision:
        # ENC-TSK-U13 / ENC-ISS-961: request shape and origin, before the card is read.
        refusal = _decision_request_guard(event)
        if refusal is not None:
            _log_escalation_refusal(match_escalation_decision.group(1), match_escalation_decision.group(2),
                                    match_escalation_decision.group(3), event, refusal)
            return refusal
        return _handle_escalation_decision(
            match_escalation_decision.group(1),
            match_escalation_decision.group(2),
            match_escalation_decision.group(3),
            event,
            claims or {},
        )

    # POST /api/v1/coordination/components/{componentId}/{action} where action is
    # one of the ENC-FTR-076 v2 / ENC-TSK-F40 state-machine actions.
    # advance/add_edge/remove_edge are agent+io; revert/deprecate/restore are io-only
    # (enforced inside the handlers via _is_cognito_session checks).
    match_comp_f40 = re.fullmatch(
        r"/api/v1/coordination/components/([A-Za-z0-9_\-]+)/"
        r"(advance|add_edge|remove_edge|deprecate|restore|revert|cloudwatch_event)",
        path,
    )
    if method == "POST" and match_comp_f40:
        comp_id = match_comp_f40.group(1)
        action = match_comp_f40.group(2)
        if action == "advance":
            return _handle_components_advance(comp_id, event, claims or {})
        if action == "add_edge":
            return _handle_components_add_edge(comp_id, event, claims or {})
        if action == "remove_edge":
            return _handle_components_remove_edge(comp_id, event, claims or {})
        if action == "deprecate":
            return _handle_components_deprecate(comp_id, event, claims or {})
        if action == "restore":
            return _handle_components_restore(comp_id, event, claims or {})
        if action == "revert":
            return _handle_components_revert(comp_id, event, claims or {})
        if action == "cloudwatch_event":
            return _handle_components_cloudwatch_event(comp_id, event)

    # GET /api/v1/coordination/components/{componentId}
    match_comp = re.fullmatch(r"/api/v1/coordination/components/([A-Za-z0-9_\-]+)", path)
    if method == "GET" and match_comp:
        return _handle_components_get(match_comp.group(1))

    # PATCH /api/v1/coordination/components/companion-list (ENC-TSK-U25-0F): before {componentId}
    if method == "PATCH" and path == _ownership_api.COMPANION_ROUTE:
        return _ownership_api.write_companion_list(_HOST, event, claims or {})

    # PATCH /api/v1/coordination/components/scope-mode (ENC-TSK-U27-0H): before {componentId}
    if method == "PATCH" and path == _ownership_api.SCOPE_MODE_ROUTE:
        return _ownership_api.write_scope_mode(_HOST, event, claims or {})

    # PATCH /api/v1/coordination/components/{componentId}
    if method == "PATCH" and match_comp:
        return _handle_components_update(match_comp.group(1), event, claims or {})

    # DELETE /api/v1/coordination/components/{componentId}
    if method == "DELETE" and match_comp:
        return _handle_components_delete(match_comp.group(1), event, claims or {})

    # --- Phase 2b: Projects routes (auth required, read-only) ---

    # GET /api/v1/coordination/projects
    if method == "GET" and path == "/api/v1/coordination/projects":
        return _handle_projects_list(event)

    # GET /api/v1/coordination/projects/{projectId}
    match_project = re.fullmatch(r"/api/v1/coordination/projects/([a-z0-9_-]+)", path)
    if method == "GET" and match_project:
        return _handle_projects_get(match_project.group(1))

    # ENC-TSK-T64-0A: the repo registry (BRD DOC-DAA271DB76AF 5.2)
    if method == "GET" and path == "/api/v1/coordination/code-repos":
        return _handle_code_repos_registry(event)
    if method == "POST" and path == "/api/v1/coordination/code-repos/seed":
        return _handle_code_repos_seed(event, claims or {})
    # ENC-TSK-T66-0A: the delivery lease (read, check, io's revoke). No route here can create one.
    if method == "GET" and path == "/api/v1/coordination/delivery-leases":
        return _handle_delivery_lease_get(event)
    if method == "POST" and path == "/api/v1/coordination/delivery-leases/revoke":
        return _handle_delivery_lease_revoke(event, claims or {})
    match_project_repos = re.fullmatch(r"/api/v1/coordination/projects/([a-z0-9_-]+)/code-repos", path)
    if match_project_repos and method == "GET":
        return _handle_project_code_repos_get(match_project_repos.group(1))
    if match_project_repos and method == "PUT":
        return _handle_project_code_repos_put(match_project_repos.group(1), event, claims or {})

    # --- Unified auth token management (auth required) ---

    # --- Agent-credential lifecycle (ENC-TSK-J04 / ENC-FTR-074 Ph3) ---

    # POST /api/v1/coordination/agents/credentials — issue
    if method == "POST" and path == "/api/v1/coordination/agents/credentials":
        return _handle_agent_credential_issue(event)

    # POST /api/v1/coordination/agents/credentials/{id}/rotate
    match_cred_rotate = re.fullmatch(
        r"/api/v1/coordination/agents/credentials/(CRED-[0-9a-fA-F]+)/rotate", path
    )
    if method == "POST" and match_cred_rotate:
        return _handle_agent_credential_rotate(match_cred_rotate.group(1), event)

    # POST /api/v1/coordination/agents/credentials/{id}/revoke
    match_cred_revoke = re.fullmatch(
        r"/api/v1/coordination/agents/credentials/(CRED-[0-9a-fA-F]+)/revoke", path
    )
    if method == "POST" and match_cred_revoke:
        return _handle_agent_credential_revoke(match_cred_revoke.group(1), event)

    # --- ENC-TSK-I38: Agent identity routes (ported to v4/main by ENC-TSK-J43) ---

    # GET /api/v1/coordination/agents/sessions
    if method == "GET" and path == "/api/v1/coordination/agents/sessions":
        return _handle_agent_session_list(event)

    # POST /api/v1/coordination/agents/sessions
    if method == "POST" and path == "/api/v1/coordination/agents/sessions":
        return _handle_agent_session_register(event, claims or {})

    # POST /api/v1/coordination/agents/sessions/claim
    if method == "POST" and path == "/api/v1/coordination/agents/sessions/claim":
        return _handle_agent_session_claim(event, claims or {})

    # POST /api/v1/coordination/agents/sessions/checkout-release-backfill
    if method == "POST" and path == "/api/v1/coordination/agents/sessions/checkout-release-backfill":
        return _handle_agent_session_checkout_release_backfill(event)

    # GET /api/v1/coordination/agents/sessions/{id} (ENC-TSK-L35 session detail page)
    match_session_get = re.fullmatch(
        r"/api/v1/coordination/agents/sessions/([A-Za-z0-9_\-]+)", path
    )
    if method == "GET" and match_session_get:
        return _handle_agent_session_get(match_session_get.group(1))

    # POST /api/v1/coordination/agents/sessions/{id}/retire
    match_session_retire = re.fullmatch(
        r"/api/v1/coordination/agents/sessions/([A-Za-z0-9_\-]+)/retire", path
    )
    if method == "POST" and match_session_retire:
        return _handle_agent_session_retire(match_session_retire.group(1), event, claims or {})

    # GET /api/v1/coordination/agents/types
    if method == "GET" and path == "/api/v1/coordination/agents/types":
        return _handle_agent_type_list(event)

    # POST /api/v1/coordination/agents/types
    if method == "POST" and path == "/api/v1/coordination/agents/types":
        return _handle_agent_type_register(event, claims or {})

    # GET /api/v1/coordination/auth/tokens
    if method == "GET" and path == "/api/v1/coordination/auth/tokens":
        return _handle_auth_tokens_list()

    # POST /api/v1/coordination/auth/tokens
    if method == "POST" and path == "/api/v1/coordination/auth/tokens":
        return _handle_auth_tokens_create(event)

    # DELETE /api/v1/coordination/auth/tokens/{tokenId}
    match_auth_token_delete = re.fullmatch(r"/api/v1/coordination/auth/tokens/([A-Za-z0-9\-]+)", path)
    if method == "DELETE" and match_auth_token_delete:
        return _handle_auth_token_delete(match_auth_token_delete.group(1))

    # PATCH /api/v1/coordination/auth/permissions/{tokenId}
    match_auth_permissions = re.fullmatch(r"/api/v1/coordination/auth/permissions/([A-Za-z0-9\-]+)", path)
    if method == "PATCH" and match_auth_permissions:
        return _handle_auth_permissions_update(match_auth_permissions.group(1), event)

    # --- OAuth client management (ENC-FTR-031) ---

    # GET /api/v1/coordination/auth/oauth-clients
    if method == "GET" and path == "/api/v1/coordination/auth/oauth-clients":
        return _handle_oauth_clients_list()

    # POST /api/v1/coordination/auth/oauth-clients
    if method == "POST" and path == "/api/v1/coordination/auth/oauth-clients":
        return _handle_oauth_clients_create(event)

    # DELETE /api/v1/coordination/auth/oauth-clients/{clientId}
    match_oauth_delete = re.fullmatch(r"/api/v1/coordination/auth/oauth-clients/([A-Za-z0-9_\-]+)", path)
    if method == "DELETE" and match_oauth_delete:
        return _handle_oauth_client_delete(match_oauth_delete.group(1))

    # PATCH /api/v1/coordination/auth/oauth-clients/{clientId}/usage
    match_oauth_usage = re.fullmatch(r"/api/v1/coordination/auth/oauth-clients/([A-Za-z0-9_\-]+)/usage", path)
    if method == "PATCH" and match_oauth_usage:
        return _handle_oauth_client_usage(match_oauth_usage.group(1))

    # PATCH /api/v1/coordination/auth/oauth-clients/{clientId}/permissions
    match_oauth_perms = re.fullmatch(r"/api/v1/coordination/auth/oauth-clients/([A-Za-z0-9_\-]+)/permissions", path)
    if method == "PATCH" and match_oauth_perms:
        return _handle_oauth_client_permissions_update(match_oauth_perms.group(1), event)

    # POST /api/v1/coordination/auth/cognito/session
    if method == "POST" and path == "/api/v1/coordination/auth/cognito/session":
        return _handle_auth_cognito_terminal_session(event, claims or {})

    # --- Existing coordination routes ---

    # GET/POST /api/v1/coordination/mcp
    # Auth required (Cognito cookie or X-Coordination-Internal-Key).
    if method in {"GET", "POST"} and path == COORDINATION_MCP_HTTP_PATH:
        return _handle_mcp_http(event, claims or {})

    # POST /api/v1/coordination/requests
    if method == "POST" and path == "/api/v1/coordination/requests":
        return _handle_create_request(event, claims or {})

    # GET /api/v1/coordination/requests/{requestId}
    match_get = re.fullmatch(r"/api/v1/coordination/requests/([A-Za-z0-9\-]+)", path)
    if method == "GET" and match_get:
        request_id = match_get.group(1)
        return _handle_get_request(request_id)

    # POST /api/v1/coordination/requests/{requestId}/dispatch
    match_dispatch = re.fullmatch(r"/api/v1/coordination/requests/([A-Za-z0-9\-]+)/dispatch", path)
    if method == "POST" and match_dispatch:
        request_id = match_dispatch.group(1)
        return _handle_dispatch_request(event, request_id)

    # POST /api/v1/coordination/sessions/{sessionId}/message (ENC-FTR-018)
    match_session_msg = re.fullmatch(r"/api/v1/coordination/sessions/([A-Za-z0-9\-]+)/message", path)
    if method == "POST" and match_session_msg:
        session_id = match_session_msg.group(1)
        return _handle_chat_message(event, session_id, claims or {})

    # POST /api/v1/coordination/session-init/classify-intent (ENC-FTR-084 Ph1 / ENC-TSK-I93)
    if method == "POST" and path == "/api/v1/coordination/session-init/classify-intent":
        return _handle_session_init_classify_intent(event, claims or {})

    # POST /api/v1/coordination/session-init/intent-centroid-drift (ENC-FTR-084 Ph1, AC-3)
    if method == "POST" and path == "/api/v1/coordination/session-init/intent-centroid-drift":
        return _handle_session_init_intent_drift(event, claims or {})

    return _error(404, f"Unsupported route: {method} {path}")
