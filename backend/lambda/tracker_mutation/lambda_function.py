"""tracker_mutation/lambda_function.py — Full Tracker CRUD API

Lambda API for the Enceladus project tracker. Serves both the PWA UI (Cognito JWT)
and the MCP server (X-Coordination-Internal-Key).

Routes (via API Gateway):
  GET    /api/v1/tracker/pending-updates                          — pending updates
  GET    /api/v1/tracker/{project}                                — list records
  GET    /api/v1/tracker/{project}/{type}/{id}                    — get record
  GET    /api/v1/tracker/_/{type}/{id}                            — get record, project derived from the id (ENC-TSK-Q10)
  POST   /api/v1/tracker/{project}/{type}                         — create record
  PATCH  /api/v1/tracker/{project}/{type}/{id}                    — update field / PWA action
  POST   /api/v1/tracker/{project}/{type}/{id}/log                — append worklog
  POST   /api/v1/tracker/{project}/{type}/{id}/checkout           — session checkout
  DELETE /api/v1/tracker/{project}/{type}/{id}/checkout            — session release
  POST   /api/v1/tracker/{project}/{type}/{id}/acceptance-evidence — set evidence
  POST   /api/v1/tracker/{project}/relationship                    — create typed edge
  DELETE /api/v1/tracker/{project}/relationship                    — delete typed edge
  GET    /api/v1/tracker/{project}/relationship                    — list typed edges
  OPTIONS *                                                        — CORS preflight

Auth:
  1. X-Coordination-Internal-Key header (service-to-service, MCP server)
  2. enceladus_id_token cookie (Cognito JWT, PWA users)

Environment variables:
  DYNAMODB_TABLE          default: devops-project-tracker
  DYNAMODB_REGION         default: us-west-2
  PROJECTS_TABLE          default: projects
  COGNITO_USER_POOL_ID    us-east-1_b2D0V3E1k
  COGNITO_CLIENT_ID       6q607dk3liirhtecgps7hifmlk
  COORDINATION_INTERNAL_API_KEY  (service auth key)
  CHECKOUT_TOKENS_TABLE   default: enceladus-checkout-tokens (SCI gate, ENC-ISS-441)
  AGENT_SESSIONS_TABLE    default: agent-sessions (SCI gate, ENC-ISS-441)
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import os
import re
import sys
import time
import uuid

_WA_T0 = time.perf_counter()  # ENC-TSK-S26-0A: init_ms origin
from typing import Any, Dict, List, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request
from urllib.parse import unquote

import boto3

# ENC-TSK-H08 (F63): resolve feature flags from AppConfig with env-var fallback,
# mirroring coordination_api. The appconfig_flags submodule ships only in shared
# layer :10. ENC-TSK-H28: import defensively so a function still on :7 (e.g. gamma
# pending the layer heal, ENC-ISS-197) degrades to the env-var fallback instead of
# ImportError-bricking the whole Lambda at module load (ENC-LSN-053 resilience class).
try:
    from enceladus_shared.appconfig_flags import flag as _appconfig_flag
except ImportError:  # layer :7 lacks appconfig_flags — fall back to a direct env read
    def _appconfig_flag(name, *, env_fallback=None, default=False):
        raw = os.environ.get(env_fallback, "") if env_fallback else ""
        return raw.strip().lower() == "true" if raw != "" else bool(default)
# ENC-TSK-T66-0A (BRD DOC-DAA271DB76AF 5.5): the delivery lease module. One source in the shared
# layer, vendored to this function's root by .build_extras (the layer in use predates it). A build
# that has neither copy leaves _delivery_lease None and the delivery_lease handler fails closed.
try:
    import delivery_lease as _delivery_lease
except ImportError:
    try:
        from enceladus_shared import delivery_lease as _delivery_lease
    except ImportError:
        _delivery_lease = None  # type: ignore[assignment]
# ENC-TSK-U34: the repo_add card. Same packaging; without it the handler fails closed.
try:
    import repo_add as _repo_add
except ImportError:
    try:
        from enceladus_shared import repo_add as _repo_add
    except ImportError:
        _repo_add = None  # type: ignore[assignment]
try:
    from enceladus_shared.version_seq import allocate_version_seq, version_seq_attr, version_seq_update_clause

    _VERSION_SEQ_AVAILABLE = True
except ImportError:
    try:
        from version_seq_util import allocate_version_seq, version_seq_attr, version_seq_update_clause

        _VERSION_SEQ_AVAILABLE = True
    except ImportError:
        _VERSION_SEQ_AVAILABLE = False
# ENC-TSK-S94 (ENC-ISS-908): the sequencing rule itself, imported separately from the
# three primitives above because the PINNED layer (SharedLayerArn default
# enceladus-shared:15, infrastructure/cloudformation/02-compute.yaml) does not carry it
# yet -- at that pin this resolves to the bundled version_seq_util copy, and to the layer
# once a later version is published. Unguarded imports of a symbol a pinned layer lacks
# are what produced the :7 and :10 Runtime.ImportModuleError incidents recorded on that
# parameter, so every hop is guarded and the last one degrades instead of bricking.
try:
    from enceladus_shared.version_seq import sequenced_governed_write_clause
except ImportError:
    try:
        from version_seq_util import sequenced_governed_write_clause
    except ImportError:
        sequenced_governed_write_clause = None
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

try:  # ENC-TSK-U19: vendored to the function root by .build_extras
    import cookie_write_guard
except ImportError:  # repo checkout: the one source lives beside coordination_api
    sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "coordination_api"))
    import cookie_write_guard

import component_scope  # ENC-TSK-U27-0B: components, the scope fields and the latch
import train_actor  # ENC-TSK-V49: the server's own actor on a task of a train

from transition_type_matrix import (
    MATRIX_VERSION,
    CLOSED_EVIDENCE,
    DEPLOY_SUCCESS_EVIDENCE,
    IMMUTABLE_TRANSITION_TYPES,
    STRICTNESS_RANK,
    VALID_TRANSITION_TYPES,
    get_deploy_success_gate,
    is_immutable_type,
)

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


def _first_nonempty_env(*names: str) -> str:
    for name in names:
        value = str(os.environ.get(name, "")).strip()
        if value:
            return value
    return ""

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

DYNAMODB_TABLE = os.environ.get("DYNAMODB_TABLE", "devops-project-tracker")
DYNAMODB_REGION = os.environ.get("DYNAMODB_REGION", "us-west-2")
PROJECTS_TABLE = os.environ.get("PROJECTS_TABLE", "projects")
# ENC-TSK-U27-0B: read-only here (component ids at create and set, the ownership-mode rows).
COMPONENTS_TABLE = os.environ.get("COMPONENTS_TABLE", "component-registry")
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
GITHUB_INTEGRATION_API_BASE = os.environ.get("GITHUB_INTEGRATION_API_BASE", "")
CORS_ORIGIN = os.environ.get("CORS_ORIGIN", "https://enceladus.jreese.net")
# ENC-FTR-037: checkout service gate key — only checkout_service Lambda may change task status
CHECKOUT_SERVICE_KEY = os.environ.get("CHECKOUT_SERVICE_KEY", "")
# ENC-ISS-441 / ENC-TSK-J93: SCI enforcement gate stores. SCI tokens (minted
# by coordination_api agent.claim, ENC-TSK-J92) live in the checkout-tokens
# table; the grandfather-epoch check and last_activity_at touch read the
# agent-sessions store (ENC-FTR-117 / ENC-TSK-I37).
CHECKOUT_TOKENS_TABLE = os.environ.get("CHECKOUT_TOKENS_TABLE", "enceladus-checkout-tokens")
AGENT_SESSIONS_TABLE = os.environ.get("AGENT_SESSIONS_TABLE", "agent-sessions")
MAX_NOTE_LENGTH = 2000
# ENC-FTR-052: Governed Lesson Primitive — feature flag
# ENC-TSK-H08 (F63): AppConfig is the source of truth (env_fallback preserves legacy/local behavior)
ENABLE_LESSON_PRIMITIVE = _appconfig_flag("enable_lesson_primitive", env_fallback="ENABLE_LESSON_PRIMITIVE")

# ---------------------------------------------------------------------------
# ENC-TSK-H46 / B63 Phase 2A — Lifecycle Service extraction.
# When enable_lifecycle_service_extraction is ON, the standalone Lifecycle Service is the SOLE
# authority for transition_type_matrix validation, STRICTNESS_RANK enforcement, and subtask gates
# on task status transitions. Invocation is synchronous and FAIL-CLOSED: any invoke failure rejects
# the transition (no inline fallback). The inline validators below are retained ONLY as the
# flag-OFF rollback path (ENC-TSK-H46 AC #3). Flag is read at request time so an AppConfig toggle
# takes effect (and rolls back) without a redeploy.
# ---------------------------------------------------------------------------
LIFECYCLE_SERVICE_FUNCTION = os.environ.get("LIFECYCLE_SERVICE_FUNCTION", "")
_lambda_client = None


def _get_lambda_client():
    global _lambda_client
    if _lambda_client is None:
        _lambda_client = boto3.client(
            "lambda",
            region_name=DYNAMODB_REGION,
            config=Config(
                retries={"max_attempts": 2, "mode": "standard"},
                read_timeout=5,
                connect_timeout=2,
            ),
        )
    return _lambda_client


def _nested_target(fn: str) -> str:
    """ENC-TSK-S39-0C: qualify nested service invokes with the `live` alias (ENC-ISS-654).
    NESTED_INVOKE_QUALIFIER (default 'live'); empty string => unqualified (rollback switch)."""
    q = os.environ.get("NESTED_INVOKE_QUALIFIER", "live").strip()
    return f"{fn}:{q}" if q and fn else fn


def _wa_add_ms(key: str, t0: float) -> None:
    """Accumulate nested-invoke wall time into the [WRITE-AUDIT] timing map (no-op outside a write)."""
    if _WA:
        _WA["t"][key] = _WA["t"].get(key, 0.0) + (time.perf_counter() - t0) * 1000


def _lifecycle_service_enabled() -> bool:
    """Read the AppConfig flag at request time (independent toggle + rollback, ENC-TSK-H46 AC #3)."""
    return _appconfig_flag("enable_lifecycle_service_extraction", env_fallback="ENABLE_LIFECYCLE_SERVICE")


def _arc_walker_enabled() -> bool:
    """ENC-TSK-H85 / ENC-FTR-111 Phase 1 — the Universal Arc-Walker is behind its OWN independent
    feature flag, read at request time so it toggles (and rolls back) without a redeploy. It is
    deliberately separate from enable_lifecycle_service_extraction: the validation extraction (H46)
    and the synchronous mechanical walk (this task) graduate independently (DOC-078C57FC1BE6 §11)."""
    return _appconfig_flag("enable_arc_walker", env_fallback="ENABLE_ARC_WALKER")


def _invoke_lifecycle_action(payload: dict):
    """Synchronously invoke the Lifecycle Service for an arbitrary action and return its raw verdict
    dict, or None on ANY failure. Unlike _invoke_lifecycle_service this does NOT require an ``allow``
    key, so it serves the ENC-TSK-H85 arc-walker which consumes the evaluate_auto_walk verdict
    (auto_walkable / gate_class / matrix_version) in addition to validate_transition."""
    fn = LIFECYCLE_SERVICE_FUNCTION
    if not fn:
        logger.error("[H85] LIFECYCLE_SERVICE_FUNCTION not configured; arc-walk skipped")
        return None
    try:
        _t0 = time.perf_counter()
        try:
            resp = _get_lambda_client().invoke(
                FunctionName=_nested_target(fn),
                InvocationType="RequestResponse",
                Payload=json.dumps(payload).encode("utf-8"),
            )
        finally:
            _wa_add_ms("t_lifecycle_ms", _t0)
        if resp.get("FunctionError"):
            logger.error("[H85] Lifecycle Service FunctionError=%s", resp.get("FunctionError"))
            return None
        body = resp.get("Payload")
        raw = body.read() if hasattr(body, "read") else body
        verdict = json.loads(raw)
        if not isinstance(verdict, dict):
            logger.error("[H85] Lifecycle Service returned malformed verdict: %r", verdict)
            return None
        return verdict
    except Exception as exc:  # noqa: BLE001
        logger.error("[H85] Lifecycle Service invoke failed: %s", exc)
        return None


def _invoke_lifecycle_service(payload: dict):
    """Synchronously invoke the Lifecycle Service and return its verdict dict, or None on ANY
    failure (function not configured, invoke error, FunctionError, malformed verdict). Returning
    None signals the caller to FAIL CLOSED — there is no inline fallback when the flag is ON
    (ENC-TSK-H46 AC #2)."""
    fn = LIFECYCLE_SERVICE_FUNCTION
    if not fn:
        logger.error("[H46] LIFECYCLE_SERVICE_FUNCTION not configured; failing closed")
        return None
    try:
        _t0 = time.perf_counter()
        try:
            resp = _get_lambda_client().invoke(
                FunctionName=_nested_target(fn),
                InvocationType="RequestResponse",
                Payload=json.dumps(payload).encode("utf-8"),
            )
        finally:
            _wa_add_ms("t_lifecycle_ms", _t0)
        if resp.get("FunctionError"):
            logger.error("[H46] Lifecycle Service FunctionError=%s", resp.get("FunctionError"))
            return None
        body = resp.get("Payload")
        raw = body.read() if hasattr(body, "read") else body
        verdict = json.loads(raw)
        if not isinstance(verdict, dict) or "allow" not in verdict:
            logger.error("[H46] Lifecycle Service returned malformed verdict: %r", verdict)
            return None
        return verdict
    except Exception as exc:  # noqa: BLE001
        logger.error("[H46] Lifecycle Service invoke failed: %s", exc)
        return None

# ---------------------------------------------------------------------------
# ENC-TSK-L06 / B63 Phase 2 AC-6 — ID Service extraction.
# When enable_id_service_extraction is ON, the standalone ID Service is the SOLE authority
# for record-ID allocation (counter items now live in a dedicated enceladus-id-counters
# table that only the ID Service's IAM role can touch — AC-0), the idempotency-key
# contract, and HMAC provenance signing. Invocation is synchronous and FAIL-CLOSED,
# mirroring the Lifecycle Service (H46) posture exactly: any invoke failure REJECTS the
# create — there is no inline fallback to a different generation path when the flag is ON
# (an ID-generation failure silently falling back would defeat the IAM isolation
# property). The inline _next_record_id()/_encode_base36() path below (which still reads/
# writes legacy counter#* rows in THIS table) is retained ONLY as the flag-OFF rollback
# (zero-behavior-change deploy, matching the H46/H47 precedent).
# ---------------------------------------------------------------------------
ID_SERVICE_FUNCTION = os.environ.get("ID_SERVICE_FUNCTION", "")


def _id_service_enabled() -> bool:
    """Read the AppConfig flag at request time (independent toggle + rollback, ENC-TSK-L06)."""
    return _appconfig_flag("enable_id_service_extraction", env_fallback="ENABLE_ID_SERVICE")


def _invoke_id_service(payload: dict):
    """Synchronously invoke the ID Service and return its verdict dict, or None on ANY
    failure (function not configured, invoke error, FunctionError, malformed verdict).
    Returning None signals the caller to FAIL CLOSED — there is no inline fallback when the
    flag is ON (ENC-TSK-L06, mirrors ENC-TSK-H46 AC #2)."""
    fn = ID_SERVICE_FUNCTION
    if not fn:
        logger.error("[L06] ID_SERVICE_FUNCTION not configured; failing closed")
        return None
    try:
        _t0 = time.perf_counter()
        try:
            resp = _get_lambda_client().invoke(
                FunctionName=_nested_target(fn),
                InvocationType="RequestResponse",
                Payload=json.dumps(payload).encode("utf-8"),
            )
        finally:
            _wa_add_ms("t_id_service_ms", _t0)
        if resp.get("FunctionError"):
            logger.error("[L06] ID Service FunctionError=%s", resp.get("FunctionError"))
            return None
        body = resp.get("Payload")
        raw = body.read() if hasattr(body, "read") else body
        verdict = json.loads(raw)
        if not isinstance(verdict, dict) or "allow" not in verdict:
            logger.error("[L06] ID Service returned malformed verdict: %r", verdict)
            return None
        return verdict
    except Exception as exc:  # noqa: BLE001
        logger.error("[L06] ID Service invoke failed: %s", exc)
        return None


def _record_id_boundary_violation(body: dict, record_type: str, field: str) -> None:
    """ENC-TSK-L06 AC-4: best-effort trust-score feedback on an ID_BOUNDARY_VIOLATION reject.
    Fires the ID Service's record_violation action (fire-and-forget style — failures are
    logged and swallowed, matching the Scoring Service SNS-publish failure-isolation
    precedent: the 400 rejection to the caller is the source of truth and must never be
    blocked or altered by a violation-logging side-channel issue)."""
    if not ID_SERVICE_FUNCTION:
        return
    try:
        ws = _normalize_write_source(body)
        caller_identity = ws.get("provider") or "unknown"
        _get_lambda_client().invoke(
            FunctionName=_nested_target(ID_SERVICE_FUNCTION),
            InvocationType="Event",  # fire-and-forget; never blocks the 400 response
            Payload=json.dumps({
                "action": "record_violation",
                "caller_identity": caller_identity,
                "record_type": record_type,
                "detail": f"forbidden field '{field}' present in create payload",
            }).encode("utf-8"),
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("[L06] ID boundary violation trust-score notify failed: %s", exc)

# ---------------------------------------------------------------------------
# ENC-TSK-H47 / B63 Phase 2B — Scoring Service extraction.
# When enable_scoring_service_extraction is ON, the standalone, SNS-triggered Scoring Service is the
# SOLE owner of lesson constitutional scoring: tracker_mutation writes the lesson with
# scoring_status='pending' (skipping the inline pillar_composite/resonance computation) and publishes
# a {lesson.scoring.requested} message to the lesson-scoring SNS topic; the Scoring Service computes
# the scores asynchronously and flips scoring_status -> 'scored'. When OFF (default), the inline
# scoring below runs exactly as before and the lesson is written already-scored — that is the
# zero-behavior-change rollback path (ENC-TSK-H47 AC #3). Unlike the synchronous, FAIL-CLOSED
# Lifecycle Service (H46), this path is async and best-effort about the SNS publish: the lesson
# write is the source of truth and is never blocked by a notification-side-channel failure (a
# missed publish leaves the lesson scoring_status='pending' for a re-drive, never an unscored task
# CRUD failure). The flag is read at request time so an AppConfig toggle takes effect — and rolls
# back — without a redeploy.
# ---------------------------------------------------------------------------
LESSON_SCORING_TOPIC_ARN = os.environ.get("LESSON_SCORING_TOPIC_ARN", "")
_sns_client = None


def _get_sns():
    global _sns_client
    if _sns_client is None:
        _sns_client = boto3.client(
            "sns",
            region_name=DYNAMODB_REGION,
            config=Config(retries={"max_attempts": 2, "mode": "standard"}),
        )
    return _sns_client


def _scoring_service_enabled() -> bool:
    """Read the AppConfig flag at request time (independent toggle + rollback, ENC-TSK-H47 AC #3)."""
    return _appconfig_flag("enable_scoring_service_extraction", env_fallback="ENABLE_SCORING_SERVICE")


def _publish_lesson_scoring_request(project_id: str, record_id: str, item_id: str,
                                    pillar_scores: Dict[str, float]) -> bool:
    """Publish a {lesson.scoring.requested} SNS message so the Scoring Service can score the lesson
    asynchronously. Best-effort: returns True on publish, False otherwise. Failures are logged and
    swallowed — the lesson DynamoDB write is the source of truth and must never be blocked by an SNS
    side-channel failure (the lesson simply stays scoring_status='pending' until a re-drive)."""
    if not LESSON_SCORING_TOPIC_ARN:
        logger.error("[H47] LESSON_SCORING_TOPIC_ARN not configured; lesson %s left scoring_status=pending", record_id)
        return False
    payload = {
        "event_type": "lesson.scoring.requested",
        "schema_version": 1,
        "project_id": project_id,
        "record_id": record_id,
        "item_id": item_id,
        "pillar_scores": pillar_scores,
    }
    try:
        _get_sns().publish(
            TopicArn=LESSON_SCORING_TOPIC_ARN,
            Subject=f"Lesson scoring requested: {item_id}"[:100],
            Message=json.dumps(payload),
        )
        return True
    except Exception as exc:  # noqa: BLE001
        logger.error("[H47] lesson scoring SNS publish failed for %s: %s", record_id, exc)
        return False

# Valid record types and their closed/default statuses
_RECORD_TYPES = {"task", "issue", "feature", "lesson", "plan", "generation"}
_CLOSED_STATUS = {"task": "closed", "issue": "closed", "feature": "completed", "lesson": "archived", "plan": "complete", "generation": "archived"}
_DEFAULT_STATUS = {"task": "open", "issue": "open", "feature": "planned", "lesson": "draft", "plan": "drafted", "generation": "drafted"}
_TRACKER_TYPE_SUFFIX = {"task": "TSK", "issue": "ISS", "feature": "FTR", "lesson": "LSN", "plan": "PLN", "generation": "GEN", "escalation": "ESC", "recipe": "REC", "recipe_run": "RUN"}
_ID_SEGMENT_TO_TYPE = {"TSK": "task", "ISS": "issue", "FTR": "feature", "LSN": "lesson", "PLN": "plan", "GEN": "generation", "ESC": "escalation", "REC": "recipe", "RUN": "recipe_run"}

# Category validation per record type
_VALID_CATEGORIES = {
    "feature": {"epic", "capability", "enhancement", "infrastructure"},
    "task": {"implementation", "investigation", "documentation", "maintenance", "validation"},
    "issue": {"bug", "debt", "risk", "security", "performance"},
    "lesson": {"pattern", "failure_mode", "resolution_pathway", "opportunity", "principle", "intention"},
    "plan": {"strategic", "tactical", "operational", "remediation"},
    "generation": {"platform"},
}
_VALID_PRIORITIES = ("P0", "P1", "P2", "P3")
# ENC-ISS-145: Use canonical matrix as sole source of truth for transition types and strictness.
# Local duplicates removed — all references now point to transition_type_matrix imports.
_VALID_TRANSITION_TYPES = tuple(sorted(VALID_TRANSITION_TYPES))
_STRICTNESS_RANK = STRICTNESS_RANK

# Status transition rules — strictly sequential, one step forward only (ENC-FTR-022)
# ENC-FTR-035: 'deployed' replaced by deploy-init / deploy-success + coding-updates re-entry arc.
# Forward path: ... merged-main → deploy-init → deploy-success → closed
# Re-entry arc:  deploy-success → coding-updates → coding-complete → ... → deploy-init
# Migration arc: deployed → deploy-success (ENC-TSK-704: migrates legacy 'deployed' tasks; remove after migration)
_VALID_TRANSITIONS = {
    "feature": {
        "planned": {"in-progress"},
        "in-progress": {"completed"},
        "completed": {"production"},
        "production": {"deprecated"},
    },
    "task": {
        "open": {"in-progress"},
        "in-progress": {"coding-complete"},
        "coding-complete": {"committed"},
        "committed": {"pr"},
        "pr": {"merged-main"},
        # backward-compat: tasks with legacy status "pushed" are treated as "pr" on read
        "merged-main": {"deploy-init"},
        "deploy-init": {"deploy-success"},
        "deploy-success": {"closed", "coding-updates"},
        "coding-updates": {"coding-complete"},
        "deployed": {"deploy-success"},  # ENC-TSK-704 migration arc — remove after all deployed→deploy-success migration completes
    },
    "issue": {
        "open": {"in-progress", "closed"},
        "in-progress": {"closed"},
    },
    "lesson": {
        "draft": {"proposed"},
        "proposed": {"accepted"},
        "accepted": {"active"},
        "active": {"superseded", "archived"},
        "superseded": {"archived"},
    },
    "plan": {
        "drafted": {"started"},
        "started": {"complete", "incomplete"},
        "incomplete": {"started"},
    },
}

# Backward (revert) transitions — allowed only with transition_evidence.revert_reason
_REVERT_TRANSITIONS = {
    "feature": {
        "in-progress": {"planned"},
        "completed": {"in-progress"},
        "production": {"completed"},
        "deprecated": {"production"},
    },
    "task": {
        "in-progress": {"open"},
        "coding-complete": {"in-progress"},
        "committed": {"coding-complete"},
        "pr": {"committed"},
        "merged-main": {"pr"},
        "deploy-init": {"merged-main"},
        "coding-updates": {"deploy-success"},
    },
    "issue": {
        "in-progress": {"open"},
    },
    "lesson": {
        "proposed": {"draft"},
        "accepted": {"proposed"},
        "active": {"accepted"},
    },
    "plan": {
        "started": {"incomplete"},
    },
}

# ---------------------------------------------------------------------------
# ENC-FTR-121 / ENC-TSK-J68 — Escalations: Human-Gated Mutation Override
# Surface (DOC-5B888FCA43B8), Phase 1: entity + request/read surface.
#
# Escalation items live in the EXISTING tracker table (record_id =
# "escalation#ENC-ESC-…"; no new table or GSI — Channel B purity). They are
# deliberately NOT a member of _RECORD_TYPES: the generic record CRUD,
# checkout, lifecycle, and tracker.set surfaces cannot touch them. The
# escalation FSM below is enforced normally — escalations are not themselves
# escalatable (§5.2). ENC-ESC IDs are minted by _next_record_id via the
# "escalation" entry in _TRACKER_TYPE_SUFFIX (ID Boundary Rule holds).
# ---------------------------------------------------------------------------
ENABLE_ESCALATION_PRIMITIVE = _appconfig_flag(
    "enable_escalation_primitive",
    env_fallback="ENABLE_ESCALATION_PRIMITIVE",
    default=True,
)

# §5.2 escalation status lifecycle. `failed` is retryable in place
# (ENC-TSK-P89): a failed apply (e.g. a DynamoDB ValidationException on the
# target write) can be re-driven via failed->applying without minting a new
# escalation, so long as applied_at is still unset. The conditional write on
# the current status value (approved OR failed) keeps exactly-once semantics
# even when two re-drives race.
_ESCALATION_FSM = {
    "requested": {"approved", "denied", "denied_with_guidance", "expired"},
    "approved": {"applying"},
    "applying": {"applied", "failed"},
    "denied": set(),
    "denied_with_guidance": set(),
    "applied": set(),
    "failed": {"applying"},
    # ENC-TSK-967 (F-10): fail-closed expiry terminal written by the sweeper.
    # `superseded` is deliberately NOT an escalation status (it is a normal
    # task status); the gate state superseded is derived from onExpire=regenerate.
    "expired": set(),
}
_ESCALATION_STATUSES = set(_ESCALATION_FSM.keys())
_ESCALATION_TARGET_TYPES = {"task", "issue", "feature"}


def _statuses_for_record_type(record_type: str) -> set:
    """Full dictionary-legal status universe for a record type.

    Derived from the normal transition graph (keys ∪ targets) plus the
    create-time default and the ENC-FTR-115 `superseded` alt-terminal.
    Used by direct_state_override validation, which checks status LEGALITY
    only — path legality is deliberately unchecked (§5.3): the path is
    precisely what io's approval overrides.
    """
    graph = _VALID_TRANSITIONS.get(record_type, {})
    statuses = set(graph.keys())
    for targets in graph.values():
        statuses |= set(targets)
    default_status = _DEFAULT_STATUS.get(record_type)
    if default_status:
        statuses.add(default_status)
    if record_type in ("task", "issue", "lesson"):
        statuses.add("superseded")
    return statuses


def _validate_deploy_arc_change_payload(payload: Dict, target_record_type: str) -> str:
    """§5.3 handler 1: request-time validation for deploy_arc_change."""
    if target_record_type != "task":
        return (
            "deploy_arc_change targets must be task records; "
            f"'{target_record_type}' records have no deploy arc."
        )
    new_arc = str(payload.get("new_deploy_arc_type") or "").strip()
    if not new_arc:
        return "Field 'payload.new_deploy_arc_type' is required for deploy_arc_change."
    if new_arc not in VALID_TRANSITION_TYPES:
        return (
            f"Invalid new_deploy_arc_type '{new_arc}'. "
            f"Allowed: {sorted(VALID_TRANSITION_TYPES)}"
        )
    return ""


def _validate_direct_state_override_payload(payload: Dict, target_record_type: str) -> str:
    """§5.3 handler 2: request-time validation for direct_state_override.

    Confirms target_status is dictionary-legal for the record type. Path
    legality is deliberately NOT checked here — that is what io approval
    overrides.
    """
    target_status = str(payload.get("target_status") or "").strip()
    if not target_status:
        return "Field 'payload.target_status' is required for direct_state_override."
    legal = _statuses_for_record_type(target_record_type)
    if target_status not in legal:
        return (
            f"Invalid target_status '{target_status}' for record type "
            f"'{target_record_type}'. Allowed: {sorted(legal)}"
        )
    field_values = payload.get("field_values")
    if field_values is not None and not isinstance(field_values, dict):
        return "Field 'payload.field_values' must be an object when supplied."
    return ""


def _escalation_waivable_fields(target: Dict, target_status: str) -> list:
    """Required-for-state fields the waiver sentinel covers (§5.6).

    Derived from the canonical transition matrix gate contracts: the fields a
    record landing in target_status would normally have to prove. Fields the
    escalation payload supplies (or the record already carries) are written
    verbatim; the rest get the escalation_waived sentinel — never silent null.
    """
    record_type = str(target.get("record_type") or "")
    arc = str(target.get("transition_type") or "github_pr_deploy")
    fields = []
    if record_type == "task":
        if target_status == "committed":
            fields.append("commit_sha")
        elif target_status == "deploy-success":
            gate = DEPLOY_SUCCESS_EVIDENCE.get(arc)
            if gate:
                fields.append(gate["evidence_key"])
        elif target_status == "closed":
            gate = CLOSED_EVIDENCE.get(arc)
            if gate:
                fields.append(gate["evidence_key"])
    elif record_type == "issue" and target_status == "closed":
        fields.append("evidence")
    return fields


def _escalation_waiver_sentinel(escalation_id: str, now: str) -> Dict:
    """§5.6 sentinel in DynamoDB attribute shape: known-absent by human decision."""
    return {"M": {
        "escalation_waived": {"BOOL": True},
        "escalation_id": {"S": escalation_id},
        "waived_at": {"S": now},
    }}


def _escalation_provenance_note(escalation: Dict, before: Dict, after: Dict,
                                waived: list) -> str:
    """Structured worklog description for the target record (§5.5 step 6)."""
    requested_by = escalation.get("requested_by") or {}
    approved_by = escalation.get("approved_by") or {}
    approver = approved_by.get("email") or approved_by.get("sub") or "io"
    return (
        f"[ESCALATION-APPLIED] {escalation.get('item_id')} "
        f"({escalation.get('mutation_type')}) "
        f"requested_by={requested_by.get('session_id', 'unknown')} "
        f"approved_by={approver} "
        f"before={json.dumps(before, default=str)} "
        f"after={json.dumps(after, default=str)} "
        f"waived={json.dumps(waived)}"
    )


def _apply_deploy_arc_change(project_id: str, escalation: Dict, target: Dict) -> Dict:
    """§5.3 handler 1 apply: rewrite the task's deploy arc in place.

    Single atomic UpdateItem. Checkout fields are deliberately untouched — an
    active checkout survives. checkout_transition_type (the arc snapshot the
    checkout service gates against) is rewritten alongside transition_type
    when present, which is what recomputes the remaining-lifecycle
    expectations. The ENC-FTR-060 sealing validator in _handle_update_field
    is NOT modified — this dedicated entry point applies io's approved
    override with escalation provenance as a write precondition.
    """
    new_arc = str((escalation.get("payload") or {}).get("new_deploy_arc_type") or "").strip()
    if new_arc not in VALID_TRANSITION_TYPES:
        raise ValueError(f"payload.new_deploy_arc_type '{new_arc}' is not a legal arc type")
    target_sk = f"{target.get('record_type')}#{target.get('item_id')}"
    escalation_id = str(escalation.get("item_id") or "")
    now = _now_z()
    before = {
        "transition_type": target.get("transition_type"),
        "checkout_transition_type": target.get("checkout_transition_type"),
        "checkout_state": target.get("checkout_state"),
    }
    after = {
        "transition_type": new_arc,
        "checkout_transition_type": new_arc if target.get("checkout_transition_type") else target.get("checkout_transition_type"),
        "checkout_state": target.get("checkout_state"),
    }
    note = _escalation_provenance_note(escalation, before, after, [])

    update_parts = [
        "#tt = :arc",
        "updated_at = :now",
        "last_update_note = :note",
        "sync_version = if_not_exists(sync_version, :zero) + :one",
        "history = list_append(if_not_exists(history, :empty), :hentry)",
        "escalation_provenance = list_append(if_not_exists(escalation_provenance, :empty), :esc)",
    ]
    names = {"#tt": "transition_type"}
    values = {
        ":arc": _ser_s(new_arc),
        ":now": _ser_s(now),
        ":note": _ser_s(f"Deploy arc changed via escalation {escalation_id}"),
        ":zero": {"N": "0"},
        ":one": {"N": "1"},
        ":empty": {"L": []},
        ":hentry": {"L": [{"M": {
            "timestamp": _ser_s(now),
            "status": _ser_s("worklog"),
            "description": _ser_s(note),
        }}]},
        ":esc": {"L": [_ser_s(escalation_id)]},
    }
    if target.get("checkout_transition_type"):
        update_parts.append("checkout_transition_type = :arc")
    update_parts.append("write_kind = :wk")  # ENC-TSK-S47-0B
    values[":wk"] = {"S": "governed"}

    _update_sequenced(_get_ddb(),
        TableName=DYNAMODB_TABLE,
        Key={"project_id": _ser_s(project_id), "record_id": _ser_s(target_sk)},
        UpdateExpression="SET " + ", ".join(update_parts),
        ConditionExpression="attribute_exists(record_id)",
        ExpressionAttributeNames=names,
        ExpressionAttributeValues=values,
    )
    return {"before": before, "after": after, "waived_fields": []}


# ENC-ISS-759: bookkeeping paths this applier owns outright. A field_values
# entry that names one of these is dropped rather than rendered as a second
# SET clause on the same top-level document path -- e.g. ENC-ESC-105/106
# store field_values={"status": <target_status>} restating payload.target_status
# verbatim, which under the old code made #st and #fv{i} both resolve to the
# top-level `status` path; DynamoDB rejects the whole UpdateItem with
# ValidationException "Two document paths overlap" and NOTHING gets written
# (no-partial-write -- the approval stays durable so this is safely retried
# once fixed). The authoritative value for a reserved path always wins.
_RESERVED_OVERRIDE_PATHS = {
    "status", "updated_at", "last_update_note", "sync_version",
    "history", "escalation_provenance", "escalated_closure", "closed_count",
    "write_kind",  # ENC-TSK-S47-0B: stamped by the applier; field_values may not set it
    # ENC-TSK-S94 (ENC-ISS-908): stamped by the sequencing rule on the same
    # UpdateItem; a field_values entry naming one of these would collide with that
    # fragment and DynamoDB would reject the write.
    "version_seq", "feed_scope", "t_ack", "projection_status",
    # ENC-TSK-U27-0B: the checkout service's alone (component_scope.SCOPE_FIELDS).
    "checkout_components", "scope_evidence", "scope_latch", "scope_corrections",
}


def _render_update_expression(ordered_assignments, add_clauses=None, set_suffix="") -> str:
    """Render a SET (+ optional ADD) UpdateExpression from an ordered list of
    (top_level_path, expression_snippet) pairs, one snippet per DISTINCT
    top-level attribute path.

    Raises ValueError if the same top_level_path is supplied twice. DynamoDB
    itself rejects an UpdateExpression that names one document path more than
    once ("Two document paths overlap"); this raises the same defect in-process
    so a future regression fails a unit test instead of a live UpdateItem call
    (ENC-ISS-759).
    """
    seen = set()
    set_clauses = []
    for path, expr in ordered_assignments:
        if path in seen:
            raise ValueError(
                f"duplicate top-level path in UpdateExpression: {path!r}")
        seen.add(path)
        set_clauses.append(expr)
    # ENC-TSK-S94: set_suffix carries the appendable SET fragment produced by the
    # sequencing rule (", version_seq = :vseq, feed_scope = :fscope, write_kind = ...").
    # Its top-level paths join the SAME overlap check, so a call site that also
    # assigns one of them fails here rather than at the live UpdateItem (ENC-ISS-759),
    # and it is spliced before any ADD clause (ENC-TSK-P49).
    suffix = str(set_suffix or "")
    for assignment in suffix.split(","):
        assignment = assignment.strip()
        if not assignment:
            continue
        path = assignment.split("=", 1)[0].strip()
        if path in seen:
            raise ValueError(
                f"duplicate top-level path in UpdateExpression: {path!r}")
        seen.add(path)
    expression = "SET " + ", ".join(set_clauses) + suffix
    if add_clauses:
        expression += " ADD " + ", ".join(add_clauses)
    return expression


def _apply_direct_state_override(project_id: str, escalation: Dict, target: Dict) -> Dict:
    """§5.3 handler 2 apply: land the record in target_status regardless of
    path legality, with supplied field_values verbatim and §5.6 waiver
    sentinels on every unsupplied required-for-state field. Closures set
    escalated_closure=true (ENC-FTR-118 metric filter) and, for tasks,
    increment closed_count for organic-gate parity. Single atomic UpdateItem —
    a handler exception leaves the target untouched (no-partial-write).

    field_values keys that name a reserved bookkeeping path (see
    _RESERVED_OVERRIDE_PATHS, ENC-ISS-759) are dropped rather than written —
    the applier's own value for that path is authoritative — and recorded in
    the returned `after["dropped_field_values"]` plus the provenance note so
    the audit trail shows what was dropped and why.
    """
    payload = escalation.get("payload") or {}
    target_status = str(payload.get("target_status") or "").strip()
    field_values = payload.get("field_values") or {}
    if not target_status:
        raise ValueError("payload.target_status is required")
    record_type = str(target.get("record_type") or "")
    if target_status not in _statuses_for_record_type(record_type):
        raise ValueError(
            f"target_status '{target_status}' is not dictionary-legal for {record_type}")

    target_sk = f"{record_type}#{target.get('item_id')}"
    escalation_id = str(escalation.get("item_id") or "")
    now = _now_z()
    before = {"status": target.get("status")}

    dropped_field_values = {
        field: value for field, value in field_values.items()
        if field in _RESERVED_OVERRIDE_PATHS
    }
    clean_field_values = {
        field: value for field, value in field_values.items()
        if field not in _RESERVED_OVERRIDE_PATHS
    }

    waivable = _escalation_waivable_fields(target, target_status)
    waived = [
        field for field in waivable
        if field not in _RESERVED_OVERRIDE_PATHS
        and field not in clean_field_values
        and not target.get(field)
    ]
    is_closure = target_status == _CLOSED_STATUS.get(record_type, "closed")
    # ENC-TSK-U27-0B: io approved this card, so a components value is logged and never refused.
    if record_type == "task" and "components" in clean_field_values:
        component_scope.check_components(
            _get_ddb(), COMPONENTS_TABLE, clean_field_values["components"],
            project_id=project_id, point="escalation.apply", task_id=str(target.get("item_id") or ""),
            closed_at=target.get("closed_at"),
        )
    after = {"status": target_status, "field_values": sorted(clean_field_values.keys()),
             "escalated_closure": is_closure}
    if dropped_field_values:
        after["dropped_field_values"] = sorted(dropped_field_values.keys())
    note = _escalation_provenance_note(escalation, before, after, waived)
    if dropped_field_values:
        note += (" dropped_field_values="
                 f"{json.dumps(sorted(dropped_field_values.keys()))}")

    names = {"#st": "status"}
    values = {
        ":target_status": _ser_s(target_status),
        ":now": _ser_s(now),
        ":note": _ser_s(f"Status override to '{target_status}' via escalation {escalation_id}"),
        ":zero": {"N": "0"},
        ":one": {"N": "1"},
        ":empty": {"L": []},
        ":hentry": {"L": [{"M": {
            "timestamp": _ser_s(now),
            "status": _ser_s("worklog"),
            "description": _ser_s(note),
        }}]},
        ":esc": {"L": [_ser_s(escalation_id)]},
    }

    assignments = [
        ("status", "#st = :target_status"),
        ("updated_at", "updated_at = :now"),
        ("last_update_note", "last_update_note = :note"),
        ("sync_version", "sync_version = if_not_exists(sync_version, :zero) + :one"),
        ("history", "history = list_append(if_not_exists(history, :empty), :hentry)"),
        ("escalation_provenance",
         "escalation_provenance = list_append(if_not_exists(escalation_provenance, :empty), :esc)"),
    ]
    # ENC-TSK-S94 (ENC-ISS-908): this applier landed status=closed and added
    # closed_count but allocated no version_seq, so an escalated close never
    # appeared in GET /api/v1/feed/delta (a Query on version-seq-index) and a
    # client that missed the push event could not heal it until the record's next
    # sequenced write. The sequencing fragment also stamps write_kind, which is why
    # the local ("write_kind", "write_kind = :wk") assignment is gone from the list
    # above -- two assignments to one path are rejected by DynamoDB and now also by
    # _render_update_expression's overlap check.
    _esc_vseq_expr, _esc_vseq_vals = _sequencing_parts_or_governed()
    values.update(_esc_vseq_vals)

    for index, (field, value) in enumerate(sorted(clean_field_values.items())):
        name_key = f"#fv{index}"
        value_key = f":fv{index}"
        names[name_key] = str(field)
        values[value_key] = _ser_value(value)
        assignments.append((field, f"{name_key} = {value_key}"))

    for index, field in enumerate(waived):
        name_key = f"#wv{index}"
        value_key = f":wv{index}"
        names[name_key] = field
        values[value_key] = _escalation_waiver_sentinel(escalation_id, now)
        assignments.append((field, f"{name_key} = {value_key}"))

    add_clauses = []
    if is_closure:
        assignments.append(("escalated_closure", "escalated_closure = :esc_closure"))
        values[":esc_closure"] = {"BOOL": True}
        if record_type == "task":
            add_clauses.append("closed_count :one_count")
            values[":one_count"] = {"N": "1"}
            # ENC-TSK-S96-0A (W1.1): stamp closed_at, but ONLY when field_values is
            # silent about it. closed_at stays out of _RESERVED_OVERRIDE_PATHS on
            # purpose, so an io-approved escalation can supply the close time of a
            # task the backfill could not date (ruling D-21). Stamping it
            # unconditionally would name closed_at twice in one expression and
            # _render_update_expression would raise (ENC-ISS-759), breaking exactly
            # the route D-21 relies on. See DOC-B8285D689DAC section 2.
            if "closed_at" not in clean_field_values:
                _cl_expr, _cl_vals = _closed_at_set_parts(now)
                assignments.append(("closed_at", _cl_expr.lstrip(", ")))
                values.update(_cl_vals)

    update_expression = _render_update_expression(
        assignments, add_clauses, set_suffix=_esc_vseq_expr)

    _get_ddb().update_item(
        TableName=DYNAMODB_TABLE,
        Key={"project_id": _ser_s(project_id), "record_id": _ser_s(target_sk)},
        UpdateExpression=update_expression,
        ConditionExpression="attribute_exists(record_id)",
        ExpressionAttributeNames=names,
        ExpressionAttributeValues=values,
    )
    return {"before": before, "after": after, "waived_fields": waived}


# ---------------------------------------------------------------------------
# ENC-TSK-T66-0A: mutation_type delivery_lease (BRD DOC-DAA271DB76AF 5.5, D-24, A-14).
#
# A session ASKS for the delivery lease by filing this card against the task it is delivering.
# Filing writes a card, never a lease. The lease is written only by apply, which runs only from
# escalation/{id}/apply, which refuses any card that is not approved by io's human decision.
# ---------------------------------------------------------------------------

def _validate_delivery_lease_payload(payload: Dict, target_record_type: str) -> str:
    """§5.3 handler 3: request-time validation for delivery_lease."""
    if _delivery_lease is None:
        return "delivery_lease is not packaged in this function; it cannot be requested here."
    if target_record_type != "task":
        return "delivery_lease targets the task being delivered; it must be a task record."
    return _delivery_lease.validate_request_payload(payload)


def _apply_delivery_lease(project_id: str, escalation: Dict, target: Dict) -> Dict:
    """§5.3 handler 3 apply: write the lease io just approved, replacing any earlier one.

    Refuses (the card then fails, retryable) unless: the lease asks for the session that filed the
    card; that session is still live; the repo is on THIS project's registry record with the write
    flag; and the approval carries io's recorded identity. The write is conditional on lease_seq.
    """
    if _delivery_lease is None:
        raise ValueError("delivery_lease is not packaged in this function")
    payload = escalation.get("payload") if isinstance(escalation.get("payload"), dict) else {}
    problem = _delivery_lease.validate_request_payload(payload)
    if problem:
        raise ValueError(problem)
    repo = _delivery_lease.normalize_repo(payload.get("repo")) or ""
    session_id = str(payload.get("session_id") or "")
    requested_by = escalation.get("requested_by") if isinstance(escalation.get("requested_by"), dict) else {}
    if str(requested_by.get("session_id") or "") != session_id:
        raise ValueError(
            "the lease names a session other than the one that filed the card; a session asks for its own lease"
        )
    try:
        session = _read_agent_session(session_id)
    except SessionReadUnavailable as exc:
        # retryable: the card goes to failed and io's approval stands; nothing is written
        raise SessionReadUnavailable(
            "SESSION_READ_UNAVAILABLE: the session could not be read; no lease was written (retry the apply)"
        ) from exc
    if not session or session.get("status") not in ("allocated", "claimed"):
        raise ValueError(f"session {session_id} is not live; a lease is never granted to a retired session")
    approved_by = escalation.get("approved_by") if isinstance(escalation.get("approved_by"), dict) else {}
    granted_by = str(approved_by.get("email") or approved_by.get("sub") or "").strip()
    if not granted_by:
        raise ValueError("the approved card records no approver; a lease is granted only on io's recorded approval")
    repo_problem = _delivery_lease_repo_problem(project_id, repo)
    if repo_problem:
        raise ValueError(repo_problem)
    # io's approval time is the decision's own (written by coordination_api when io approved), never
    # the apply time: the deadline counts from it, and it orders this card against every other.
    decision = escalation.get("decision") if isinstance(escalation.get("decision"), dict) else {}
    approved_at = _delivery_lease.parse_timestamp(decision.get("decidedAt"))
    if approved_at is None:
        raise ValueError("the approved card records no approval time; a lease is granted only on io's recorded approval")
    try:
        lease = _delivery_lease.grant(
            _get_ddb(), DYNAMODB_TABLE,
            project_id=project_id, repo=repo, session_id=session_id,
            escalation_id=str(escalation.get("item_id") or ""), granted_by=granted_by,
            approved_at=approved_at, ttl_days=payload.get("ttl_days"),
            merge_when_green=payload.get("merge_when_green") is True,
            write_source={"channel": "mutation_api", "provider": "delivery_lease_apply"},
        )
    except _delivery_lease.LeaseError as exc:
        raise ValueError(f"{exc.code}: {exc}") from None
    return {
        "before": {"holder": lease.get("replaced_session_id") or None},
        "after": {"holder": session_id, "repo": repo, "deadline": lease.get("deadline"),
                  "merge_when_green": lease.get("merge_when_green") is True},
        "lease": {k: lease.get(k) for k in ("repo", "session_id", "approved_at", "deadline", "lease_seq", "merge_when_green")},
    }


def _delivery_lease_repo_problem(project_id: str, repo: str) -> str:
    """'' when the repo is writable on THIS project's own registry record (no inheritance, D-18)."""
    entries = _delivery_lease_registry_entries(project_id)
    entry = next((e for e in entries if str(e.get("repo", "")).lower() == repo.lower()), None)
    if not entry or entry.get("write") is not True:
        return f"{repo} is not a writable repo on project '{project_id}' in the repo registry"
    return ""


def _validate_delivery_lease_request(project_id: str, payload: Dict, session_id: str) -> str:
    """Filing-time checks that need more than the payload: refuse a card that could only fail at apply.

    The lease must name the session that is filing it, that session must be live, and the repo must be
    writable on this project's registry record. Otherwise io would be asked to approve a card that
    cannot be applied."""
    if _delivery_lease is None:
        return "delivery_lease is not packaged in this function; it cannot be requested here."
    if str(payload.get("session_id") or "") != session_id:
        return "payload.session_id must be the session filing this card; a session asks for its own lease."
    session = _read_agent_session(session_id)  # raises SessionReadUnavailable: the request handler answers 503
    if not session or session.get("status") not in ("allocated", "claimed"):
        return f"session {session_id} is not live; a retired session cannot ask for a lease."
    repo = str(_delivery_lease.normalize_repo(payload.get("repo")) or "")
    problem = _delivery_lease_repo_problem(project_id, repo)
    if problem:
        return problem
    if payload.get("merge_when_green") is True:
        # ENC-TSK-T66-0B: a repo whose registry entry has no default_ref has no separate working branch, so its
        # default branch IS production. io's word for merges never covers production, so a card asking for it
        # is refused here rather than shown to him. The stored lease and check() are unchanged.
        entry = next((e for e in _delivery_lease_registry_entries(project_id) if str(e.get("repo", "")).lower() == repo.lower()), None)
        if not (entry or {}).get("default_ref"):
            return "this repo has no separate working branch, so its merges stay io's"
    return ""


def _delivery_lease_registry_entries(project_id: str) -> List[Dict[str, Any]]:
    """The repo registry entries on this one project record (no inheritance, D-18)."""
    try:
        import code_repos as _cr
    except ImportError:
        from enceladus_shared import code_repos as _cr
    return _cr.load_project_entries(_get_ddb(), PROJECTS_TABLE, project_id)


# ---------------------------------------------------------------------------
# ENC-TSK-U34: mutation_type repo_add. Filing writes a card. This function holds no GitHub key and no write
# on the projects table, so the apply asks coordination_api, which reads the card again for itself.
# ---------------------------------------------------------------------------
# Per socket step (connect, then read), so two of them stay inside this function's own 29 and a slow
# answer is recorded as a failed apply, never a card stuck in applying. A retry checks first.
_REPO_ADD_TIMEOUT_SECONDS = 12


def _repo_add_organization() -> str:
    return os.environ.get("GITHUB_QUEUE_REPO", "NX-2021-L/enceladus").split("/")[0]


def _repo_add_registry() -> Dict[str, Dict[str, Any]]:
    try:
        import code_repos as _cr
    except ImportError:
        from enceladus_shared import code_repos as _cr
    return _cr.load_registry(_get_ddb(), PROJECTS_TABLE)


def _validate_repo_add_payload(payload: Dict, target_record_type: str) -> str:
    if _repo_add is None:
        return "repo_add is not packaged in this function; it cannot be requested here."
    if target_record_type != "task":
        return "repo_add targets the task that needs the repository; it must be a task record."
    return _repo_add.validate_payload(payload)


def _validate_repo_add_request(project_id: str, payload: Dict, session_id: str) -> str:
    """Refuse at filing a card that could only fail at apply: wrong organization, already registered, or (grant_write)
    not registered on this project or already writable."""
    return _repo_add.placement_problem(payload, _repo_add_organization(), _repo_add_registry(), project_id)


def _repo_add_gate_fields(payload: Dict, gate_fields: Dict) -> str:
    """The parts of the card the requester does not get to write. '' or why the card is refused."""
    if gate_fields.get("candidates") is not None:
        return "repo_add takes no 'candidates'; file one card per repository."
    gate_fields["title"] = _repo_add.card_title(payload)
    # A created repository cannot be removed from here; that also keeps the card out of a bulk approval. The write
    # mark (grant_write) can be taken back, and the queue keeps that card single by its own rule.
    gate_fields["blastRadius"] = {"records": 1, "stacks": [], "irreversible": not _repo_add.grants_write(payload)}
    return ""


def _repo_add_url(project_id: str) -> str:
    base = os.environ.get("ENCELADUS_COORDINATION_API_BASE") or (
        "https://enceladus-gamma.jreese.net/api/v1/coordination"
        if _gov_hash_is_gamma()
        else "https://enceladus.jreese.net/api/v1/coordination"
    )
    return f"{base.rstrip('/')}/projects/{project_id}/code-repos"


def _apply_repo_add(project_id: str, escalation: Dict, target: Dict) -> Dict:
    """Ask coordination_api to carry out this one approved card. Only the card's id is sent."""
    body = json.dumps({"escalation_id": str(escalation.get("item_id") or "")}).encode("utf-8")
    problem = "no internal key is configured"
    for key in _gov_hash_keys():
        req = urllib.request.Request(_repo_add_url(project_id), data=body, method="PUT", headers={
            "Accept": "application/json", "Content-Type": "application/json",
            "User-Agent": "enceladus-tool-lambda/repo-add", "X-Coordination-Internal-Key": key,
        })
        try:
            with urllib.request.urlopen(req, timeout=_REPO_ADD_TIMEOUT_SECONDS) as resp:
                data = json.loads(resp.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as exc:
            try:
                answer = json.loads(exc.read().decode("utf-8") or "{}")
            except ValueError:
                answer = {}
            problem = str((answer or {}).get("error") or f"HTTP {exc.code}") if isinstance(answer, dict) else f"HTTP {exc.code}"
            if exc.code == 401:  # this key is not accepted; nothing ran
                continue
            raise ValueError(problem) from None
        added = data.get("added") if isinstance(data, dict) else None
        if not isinstance(added, dict) or not added.get("repo"):
            raise ValueError("coordination_api did not confirm the repository; retry the apply, it checks first")
        return {"before": {"repo_add": None}, "after": {"repo_add": added}, "repo_add": added}
    raise ValueError(f"coordination_api refused the call: {problem}")


# §5.3 mutation handler registry (v4-shaped). Each handler grows three
# functions across the feature: validate_payload (request time, Ph1/ENC-TSK-J68),
# render_diff (approval time, Ph3/ENC-TSK-J70), and apply (invoked ONLY by
# applyEscalatedMutation after io approval, Ph2/ENC-TSK-J69). Adding a third
# mutation type is a registry entry plus handler, not an architectural change.
_ESCALATION_MUTATION_HANDLERS = {
    "deploy_arc_change": {
        "validate_payload": _validate_deploy_arc_change_payload,
        "apply": _apply_deploy_arc_change,
    },
    "direct_state_override": {
        "validate_payload": _validate_direct_state_override_payload,
        "apply": _apply_direct_state_override,
    },
    "delivery_lease": {  # ENC-TSK-T66-0A
        "validate_payload": _validate_delivery_lease_payload,
        "validate_request": _validate_delivery_lease_request,
        "apply": _apply_delivery_lease,
    },
    "repo_add": {  # ENC-TSK-U34
        "validate_payload": _validate_repo_add_payload,
        "validate_request": _validate_repo_add_request,
        "gate_fields": _repo_add_gate_fields,
        "apply": _apply_repo_add,
    },
}


# ENC-FTR-076 / ENC-TSK-E08: Component lifecycle transitions.
# Components are registered in the component-registry table (separate from
# the tracker). These maps colocate the lifecycle rules with the other
# record-type transition maps following the ENC-FTR-052 Lesson precedent so
# future validators can share a single source of truth. The coordination_api
# handler enforces these maps; tracker_mutation retains them for parity with
# subsequent lifecycle-gating work.
_VALID_COMPONENT_LIFECYCLE_TRANSITIONS = {
    "proposed": {"approved", "rejected"},
    "approved": {"active", "archived"},
    "active": {"deprecated", "archived"},
    "rejected": set(),          # terminal
    "deprecated": {"archived"},
    "archived": set(),          # terminal
}

_REVERT_COMPONENT_LIFECYCLE_TRANSITIONS = {
    "approved": {"proposed"},
    "active": {"approved"},
    "deprecated": {"active"},
}

# ---------------------------------------------------------------------------
# ENC-FTR-054: Constitutional scoring (canonical: coordination_api/lambda_function.py:7247-7350)
# Pure functions copied here so every write path gets atomic scoring during PutItem.
# ---------------------------------------------------------------------------

_LESSON_PILLAR_WEIGHTS = {
    "efficiency": 0.25,
    "human_protection": 0.30,
    "intention": 0.20,
    "alignment": 0.25,
}

_VIBE_BOARD_ANCHORS = {
    "convergence": 0.12, "will": 0.10, "flow": 0.10, "play": 0.08,
    "surrender": 0.10, "force": 0.08, "balance": 0.12, "love": 0.10,
    "resonance": 0.12, "telemetry": 0.08,
}

_REQUIRED_PILLARS = {"efficiency", "human_protection", "intention", "alignment"}

# ENC-TSK-D77: Gate thresholds for lesson status transitions.
# Each target status specifies minimum metric values a lesson must meet.
_LESSON_TRANSITION_GATES = {
    "proposed": {"min_evidence_chain": 1},
    "accepted": {"min_pillar_composite": 0.4, "min_resonance": 0.3},
    "active": {
        "min_pillar_composite": 0.6,
        "min_resonance": 0.5,
        "min_confidence": 0.6,
        "min_evidence_chain": 2,
    },
}


def _compute_lesson_pillar_composite(pillar_scores):
    """Weighted pillar composite: 0.25*eff + 0.30*hp + 0.20*int + 0.25*aln."""
    composite = 0.0
    for pillar, weight in _LESSON_PILLAR_WEIGHTS.items():
        composite += weight * max(0.0, min(1.0, float(pillar_scores.get(pillar, 0.0))))
    return round(composite, 4)


def _compute_resonance_score(pillar_scores, anchor_alignments=None):
    """Vibe board resonance with anti-pattern penalties. Returns [0.0, 1.0]."""
    if anchor_alignments:
        raw = sum(w * max(0.0, min(1.0, float(anchor_alignments.get(word, 0.0))))
                  for word, w in _VIBE_BOARD_ANCHORS.items())
    else:
        eff = float(pillar_scores.get("efficiency", 0.0))
        hp = float(pillar_scores.get("human_protection", 0.0))
        intent = float(pillar_scores.get("intention", 0.0))
        align = float(pillar_scores.get("alignment", 0.0))
        anchor_alignments = {
            "convergence": (eff + align) / 2, "will": intent,
            "flow": (eff + intent) / 2, "play": align * 0.8,
            "surrender": hp * 0.9, "force": eff * 0.7,
            "balance": (eff + hp + intent + align) / 4, "love": hp,
            "resonance": align, "telemetry": (intent + eff) / 2,
        }
        raw = sum(w * max(0.0, min(1.0, anchor_alignments.get(word, 0.0)))
                  for word, w in _VIBE_BOARD_ANCHORS.items())

    # Anti-pattern penalties
    if float(anchor_alignments.get("force", 0)) > 0.7 and float(anchor_alignments.get("surrender", 0)) < 0.3:
        raw *= 0.5
    if float(anchor_alignments.get("will", 0)) > 0.7 and float(anchor_alignments.get("flow", 0)) < 0.3:
        raw *= 0.7
    if float(pillar_scores.get("efficiency", 0)) > 0.8 and float(anchor_alignments.get("love", 0)) < 0.2:
        raw *= 0.6
    if float(anchor_alignments.get("convergence", 0)) > 0.8 and float(anchor_alignments.get("play", 0)) < 0.2:
        raw *= 0.8

    return round(max(0.0, min(1.0, raw)), 4)


def _validate_pillar_scores(raw_pillar_scores, record_type="lesson"):
    """Validate pillar_scores dict. Returns (parsed_dict, error_response_or_None)."""
    if not isinstance(raw_pillar_scores, dict):
        return None, _tracker_create_validation_error(
            "Lesson creation requires 'pillar_scores' (object with efficiency, human_protection, intention, alignment, each in [0.0, 1.0]).",
            record_type=record_type,
            missing_required_fields=["pillar_scores"],
            governed_rules=[
                f"Pillar scores must be float in [0.0, 1.0]. Required pillars: {sorted(_LESSON_PILLAR_WEIGHTS.keys())}.",
                f"Gate thresholds: {json.dumps(_LESSON_TRANSITION_GATES, indent=None)}",
                "pillar_scores is required on lesson creation (ENC-FTR-054).",
            ],
        )
    missing = _REQUIRED_PILLARS - set(raw_pillar_scores.keys())
    if missing:
        return None, _tracker_create_validation_error(
            f"pillar_scores missing required keys: {sorted(missing)}. All four pillars are required.",
            record_type=record_type,
            governed_rules=[
                f"Pillar scores must be float in [0.0, 1.0]. Required pillars: {sorted(_LESSON_PILLAR_WEIGHTS.keys())}.",
                f"Gate thresholds: {json.dumps(_LESSON_TRANSITION_GATES, indent=None)}",
                "pillar_scores must include: efficiency, human_protection, intention, alignment.",
            ],
        )
    parsed = {}
    for pillar in _REQUIRED_PILLARS:
        try:
            val = float(raw_pillar_scores[pillar])
        except (TypeError, ValueError):
            return None, _tracker_create_validation_error(
                f"pillar_scores.{pillar} must be a number in [0.0, 1.0]. Got: {raw_pillar_scores[pillar]!r}",
                record_type=record_type,
                governed_rules=[
                    f"Pillar scores must be float in [0.0, 1.0]. Required pillars: {sorted(_LESSON_PILLAR_WEIGHTS.keys())}.",
                    f"Gate thresholds: {json.dumps(_LESSON_TRANSITION_GATES, indent=None)}",
                    f"pillar_scores.{pillar} must be numeric in [0.0, 1.0].",
                ],
            )
        if val < 0.0 or val > 1.0:
            return None, _tracker_create_validation_error(
                f"pillar_scores.{pillar} = {val} is out of range [0.0, 1.0].",
                record_type=record_type,
                governed_rules=[
                    f"Pillar scores must be float in [0.0, 1.0]. Required pillars: {sorted(_LESSON_PILLAR_WEIGHTS.keys())}.",
                    f"Gate thresholds: {json.dumps(_LESSON_TRANSITION_GATES, indent=None)}",
                    f"pillar_scores.{pillar} must be in [0.0, 1.0].",
                ],
            )
        parsed[pillar] = val
    if all(v == 0.0 for v in parsed.values()):
        return None, _tracker_create_validation_error(
            "All pillar_scores are zero. At least one pillar must be > 0 for constitutional evaluation.",
            record_type=record_type,
            governed_rules=[
                f"Pillar scores must be float in [0.0, 1.0]. Required pillars: {sorted(_LESSON_PILLAR_WEIGHTS.keys())}.",
                f"Gate thresholds: {json.dumps(_LESSON_TRANSITION_GATES, indent=None)}",
                "At least one pillar score must be > 0 (ENC-FTR-054 AC1).",
            ],
        )
    return parsed, None


# EventBridge event config for reopen notifications
EVENT_BUS = os.environ.get("EVENT_BUS", "default")
EVENT_SOURCE = "enceladus.tracker"
# ENC-FTR-121 Ph5 / ENC-TSK-J72: SNS topic for io's escalation email (§5.8).
# Reuses the existing devops-feed-alerts topic (subject-prefixed [ESCALATION]);
# empty/unset ARN disables publishing (logged skip — never fails the write).
ESCALATION_ALERTS_TOPIC_ARN = os.environ.get("ESCALATION_ALERTS_TOPIC_ARN", "")
EVENT_DETAIL_TYPE_REOPENED = "record.status.reopened"
# ENC-FTR-111 / ENC-TSK-H83: Artifact-Genesis telemetry for an auto_walk_opt_out latch
# (feeds ENC-TSK-B66 / the T5 ARC_WALK telemetry consumer).
EVENT_DETAIL_TYPE_OPT_OUT_LATCHED = "record.auto_walk_opt_out.latched"
# ENC-FTR-111 / ENC-TSK-H86 (T5): the matching CLEAR-side telemetry. DOC-078C57FC1BE6 §10 requires
# BOTH opt_out latch AND clear events to feed the ENC-TSK-B66 observability dashboard. The latch
# (auto-set on a human walk-back, H83) emits EVENT_DETAIL_TYPE_OPT_OUT_LATCHED; an explicit
# human/agent tracker.set(auto_walk_opt_out=...) emits latched-or-cleared via _emit_opt_out_state_event.
EVENT_DETAIL_TYPE_OPT_OUT_CLEARED = "record.auto_walk_opt_out.cleared"
# ENC-TSK-I09 (Dedup P5): io-reviewable audit feed for every MECHANICAL arc-walker
# auto-merge. One event streams per certificate-certified T-HIGH supersession the
# walker executes (DOC-DF651F07D5C2 §8 — the kill-switch + audit-feed rail).
EVENT_DETAIL_TYPE_AUTO_MERGED = "record.dedup.auto_merged"
# ENC-TSK-H85 / ENC-FTR-111 Phase 1: Artifact-Genesis audit feed for every MECHANICAL gate the
# synchronous inline arc-walker crosses on its own (DOC-078C57FC1BE6 §8/§10 — no silent mutations).
EVENT_DETAIL_TYPE_ARC_WALK = "record.arc_walk.advanced"

# ENC-FTR-111 / ENC-TSK-H83 — Universal Arc-Walker circuit breaker.
# Reserved write_source identity the (future, FTR-111 Phase 1 core / T4) arc-walker writes under.
# The walker may observe a latched circuit breaker, but is STRUCTURALLY forbidden from CLEARING it.
ARC_WALKER_ACTOR = "system:arc-walker"

# Task lifecycle ordinal ranks — mirror of lifecycle_service.STATUS_RANK / checkout_service.
# Used to classify a human task transition as non-forward (regression). 'coding-updates' is the
# deploy-success re-entry case and has no forward rank; it is handled explicitly.
_TASK_STATUS_RANK: Dict[str, int] = {
    "open": 0, "in-progress": 1, "coding-complete": 2, "committed": 3, "pr": 4,
    "merged-main": 5, "deploy-init": 6, "deploy-success": 7, "closed": 8,
}

# Type segment mapping for SK construction
_TYPE_SEG_TO_SK_PREFIX = {"task": "task", "issue": "issue", "feature": "feature", "lesson": "lesson", "plan": "plan"}

# Counter management
_TRACKER_COUNTER_PREFIX = "counter#"
_TRACKER_CREATE_MAX_ATTEMPTS = 32

# Relation fields
_RELATION_ID_FIELDS = {"related_task_ids", "related_issue_ids", "related_feature_ids"}

# ENC-TSK-F41 / DOC-546B896390EA §5: server-side-only counter fields on task
# records. Incremented atomically by the tracker lifecycle handler (closed_count
# on every task->closed transition; checkout_count on every successful
# checkout.task). Never writable by agent / io / coordination callers — any
# direct PATCH or create attempt is rejected with HTTP 400 RESERVED_FIELD.
# Feeds the FTR-076 v2 edge-immutability gates (DESIGNS / IMPLEMENTS).
_F41_RESERVED_COUNTER_FIELDS = frozenset({"closed_count", "checkout_count"})

# ENC-TSK-S96-0A (ENC-PLN-108 W1.1) / DOC-B8285D689DAC section 1: server-stamped
# lifecycle TIMESTAMPS on task records. first_checked_out_at is written once, by
# if_not_exists in the checkout UpdateItem; closed_at is written by the six close
# writers through _closed_at_set_parts. Neither is writable by an agent, io or
# coordination caller, so a direct create or tracker.set attempt is rejected with
# HTTP 400 RESERVED_FIELD -- the same posture as the F41 counters, kept in its own
# set because these are stamps rather than counters and the refusal must not claim
# they are "incremented".
#
# This does NOT close the escalation route: closed_at stays deliberately absent
# from _RESERVED_OVERRIDE_PATHS so an io-approved direct_state_override may still
# supply the close time of a task the backfill could not date (ruling D-21). That
# path runs through _apply_direct_state_override, not through this guard.
_W11_SERVER_STAMPED_TIMESTAMPS = frozenset({"first_checked_out_at", "closed_at"})

# ENC-TSK-S96-0F (ENC-PLN-108 W1.6) / DOC-5E1E205FA664 ruling D-20 and sections 5.3,
# 5.4: the optional `wave` label on task records. It is AUTHORED -- the opposite of the
# W1.1 stamps above -- so it must NOT appear in the W1.1 stamp set directly above,
# _F41_RESERVED_COUNTER_FIELDS or _RESERVED_OVERRIDE_PATHS. It is a plain string that
# is carried through without interpretation: feed_query lens_attrs() emits it as the
# corpus attribute `wave`, appsync_feed_publisher as the live-event field recordWave,
# and the ui-v2 Plans wave resolver reads it as its highest-precedence input. Making it
# anything but an optional string breaks all three.
#
# Rule: valid on task records only; a str, trimmed; at most _WAVE_MAX_LENGTH characters
# after trimming; no control characters (a label, not prose). Empty / whitespace-only
# means "no wave": omitted at create, stored as "" by tracker.set (an explicit clear --
# inert, because every consumer omits an empty value).
_WAVE_MAX_LENGTH = 64


def _normalize_wave(raw: Any) -> Tuple[str, str]:
    """Return (trimmed_wave, error_message); error_message is "" when the value is valid."""
    if raw is None:
        return "", ""
    if not isinstance(raw, str):
        return "", f"wave must be a string, got {type(raw).__name__}."
    wave = raw.strip()
    if len(wave) > _WAVE_MAX_LENGTH:
        return "", f"wave must be at most {_WAVE_MAX_LENGTH} characters after trimming; got {len(wave)}."
    if wave and not wave.isprintable():
        return "", "wave must not contain control characters or line breaks."
    return wave, ""

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logger = logging.getLogger()
logger.setLevel(logging.INFO)

import base64
import platform
import sys

# ---------------------------------------------------------------------------
# ENC-TSK-S26-0A: write-path audit line ([WRITE-AUDIT]) + correlation_id.
# Duplicated per Lambda (stdlib only, no shared layer change). One JSON line per
# mutating request; correlation_id arrives as header X-Correlation-Id or body
# field correlation_id (the body field is stripped before routing).
# ---------------------------------------------------------------------------
_WA_COLD = True
_WA: Dict[str, Any] = {}  # per-invocation state (Lambda runs one request at a time)


def _wa_hdr(event: Dict, name: str) -> str:
    for k, v in (event.get("headers") or {}).items():
        if str(k).lower() == name:
            return str(v or "").strip()
    return ""


def _wa_begin(event: Dict, context: Any, surface: str) -> None:
    global _WA_COLD
    cold, _WA_COLD = _WA_COLD, False
    _WA.clear()
    _WA.update({
        "surface": surface, "t0": time.perf_counter(), "cold_start": cold, "ddb_ops": 0, "ddb_ms": 0.0,
        "ddb_retries": 0, "t": {}, "version_seq": None, "extra": {},
        "request_id": str(getattr(context, "aws_request_id", "") or ""),
        "memory_mb": getattr(context, "memory_limit_in_mb", None),
        "function_version": getattr(context, "function_version", None),
        "correlation_id": _wa_hdr(event, "x-correlation-id"),
        "idempotency_key": _wa_hdr(event, "idempotency-key"),
    })
    raw = event.get("body")
    if isinstance(raw, str) and event.get("isBase64Encoded"):
        try:
            raw = base64.b64decode(raw).decode("utf-8")
        except Exception:  # noqa: BLE001
            return
    if isinstance(raw, str) and ("correlation_id" in raw or "idempotency_key" in raw):
        try:
            b = json.loads(raw)
        except ValueError:
            return
        if isinstance(b, dict):
            if "correlation_id" in b:  # accepted, stripped from every field write
                cid = str(b.pop("correlation_id") or "").strip()
                _WA["correlation_id"] = _WA["correlation_id"] or cid
                event["body"], event["isBase64Encoded"] = json.dumps(b), False
            _WA["idempotency_key"] = _WA["idempotency_key"] or str(b.get("idempotency_key") or "")


def _wa_ensure_correlation_id() -> str:
    """ENC-ISS-895: guarantee a correlation_id on a write whose caller sent none (non-MCP callers).

    Only inside a request wrapped by lambda_handler (_WA seeded); a generated id is prefixed `srv-` so it is
    distinguishable from a caller-supplied one. The same value lands on the record, the audit item and the
    [WRITE-AUDIT] line, which is what lets the write-path query pack join them.
    """
    if not _WA:
        return ""
    if not _WA.get("correlation_id"):
        _WA["correlation_id"] = "srv-" + uuid.uuid4().hex
        _WA["extra"]["correlation_id_generated"] = True
    return str(_WA["correlation_id"])


def _wa_timed(key: str):
    def deco(fn):
        def inner(*a, **k):
            t = time.perf_counter()
            try:
                return fn(*a, **k)
            finally:
                if _WA:
                    _WA["t"][key] = _WA["t"].get(key, 0.0) + (time.perf_counter() - t) * 1000
        inner.__name__, inner.__doc__ = fn.__name__, fn.__doc__
        return inner
    return deco


def _wa_ddb_attach(client: Any) -> None:
    try:
        client.meta.events.register("before-call.dynamodb", _wa_ddb_before)
        client.meta.events.register("after-call.dynamodb", _wa_ddb_after)
    except Exception:  # noqa: BLE001 - audit must never break a write
        pass


def _wa_ddb_before(**_kw: Any) -> None:
    if _WA:
        _WA["_ts"] = time.perf_counter()


def _wa_ddb_after(parsed: Any = None, **_kw: Any) -> None:
    if _WA:
        _WA["ddb_ops"] += 1
        _WA["ddb_ms"] += (time.perf_counter() - _WA.pop("_ts", time.perf_counter())) * 1000
        _WA["ddb_retries"] += int(((parsed or {}).get("ResponseMetadata") or {}).get("RetryAttempts") or 0)


def _wa_find_id(resp: Any) -> str:
    try:
        d = json.loads(resp.get("body") or "{}")
        for _ in range(2):
            if not isinstance(d, dict):
                break
            for k in ("record_id", "item_id", "document_id", "id"):
                if d.get(k):
                    return str(d[k]).split("#")[-1]
            d = next((v for v in d.values() if isinstance(v, dict)), None)
    except Exception:  # noqa: BLE001
        pass
    return ""


# ENC-TSK-S28-0E (BRD DOC-E32D0ED08473 B3/W2.3): ack/governed split. t_ack is the epoch-ms
# the write was acknowledged; it is stamped on the item (consumers compute governed_lag_ms
# against it) and echoed with version_seq + server_total_ms in every successful write response.
# projection_status starts "pending" on every write; graph_sync flips it to "projected".
def _wa_ack_now() -> int:
    ms = int(time.time() * 1000)
    if _WA:  # only inside a write request (never create state outside one)
        _WA["t_ack"] = ms
    return ms


def _wa_inject_ack(resp: Any) -> Any:
    """Add t_ack / version_seq / server_total_ms to a successful JSON-object response body."""
    try:
        if not _WA or not isinstance(resp, dict) or int(resp.get("statusCode", 200)) >= 400:
            return resp
        raw = resp.get("body")
        if not isinstance(raw, str) or resp.get("isBase64Encoded"):
            return resp
        body = json.loads(raw) if raw else {}
        if not isinstance(body, dict):
            return resp
        body["t_ack"] = _WA.get("t_ack") or int(time.time() * 1000)
        if _WA.get("version_seq") is not None:
            body["version_seq"] = _WA["version_seq"]
        body["server_total_ms"] = int((time.perf_counter() - _WA["t0"]) * 1000)
        resp["body"] = json.dumps(body, default=str)
    except Exception:  # noqa: BLE001 - ack fields must never break a committed write
        pass
    return resp


def _wa_emit(tool: str, project_id: str, record_id: str, status: int, extra: Optional[Dict] = None) -> None:
    try:
        if not _WA:
            return
        st = _WA
        total = (time.perf_counter() - st["t0"]) * 1000
        outcome = "success" if status < 400 else ("rejected" if status < 500 else "error")
        t = st["t"]
        line = {
            "correlation_id": st["correlation_id"] or None, "request_id": st["request_id"], "tool": tool,
            "project_id": project_id or None, "record_id": record_id or None,
            "idempotency_key": st["idempotency_key"] or None, "surface": st["surface"],
            "attempt_outcome": outcome, "success": outcome == "success", "http_status": status,
            "server_total_ms": int(total), "cold_start": st["cold_start"],
            "init_ms": _WA_INIT_MS if st["cold_start"] else 0,
            "t_auth_ms": int(t.get("t_auth_ms", 0)), "t_validate_ms": int(t.get("t_validate_ms", 0)),
            "t_counter_ms": int(t.get("t_counter_ms", 0)),
            "t_lifecycle_ms": int(t.get("t_lifecycle_ms", 0)), "t_id_service_ms": int(t.get("t_id_service_ms", 0)),
            "t_ddb_ms": int(st["ddb_ms"]),
            "ddb_ops": st["ddb_ops"], "ddb_retries": st["ddb_retries"],
            "memory_mb": st["memory_mb"], "runtime": sys.version.split()[0], "arch": platform.machine(),
            "function_version": st["function_version"], "hops": 1, "version_seq": st["version_seq"],
            "t_ack": st.get("t_ack") or int(time.time() * 1000),
        }
        line.update({k: (int(v) if k.startswith("t_") and k.endswith("_ms") else v) for k, v in t.items()
                     if k not in line})
        line.update(st.get("extra") or {})
        line.update(extra or {})
        print("[WRITE-AUDIT] " + json.dumps(line, sort_keys=True, default=str), flush=True)
    except Exception:  # noqa: BLE001
        pass
    finally:
        _WA.clear()

# ---------------------------------------------------------------------------
# AWS clients (lazy init)
# ---------------------------------------------------------------------------

_ddb = None
_events_client = None


def _get_ddb():
    global _ddb
    if _ddb is None:
        _ddb = boto3.client(
            "dynamodb",
            region_name=DYNAMODB_REGION,
            config=Config(retries={"max_attempts": 3, "mode": "standard"}),
        )
        _wa_ddb_attach(_ddb)  # ENC-TSK-S26-0A
    return _ddb


def _stamp_version_seq_on_create_item(item: Dict[str, Dict[str, str]]) -> None:
    if _WA.get("correlation_id"):  # ENC-TSK-S26-0A: correlation_id lands on the item
        item["correlation_id"] = {"S": _WA["correlation_id"]}
    if _WA.get("write_tool"):  # ENC-TSK-S26-0A: governed_lag_ms `tool` dimension source
        item["write_tool"] = {"S": _WA["write_tool"]}
    # ENC-TSK-S28-0E: ack basis + projection marker (graph_sync flips it to "projected")
    item["t_ack"] = {"N": str(_wa_ack_now())}
    item["projection_status"] = {"S": "pending"}
    item["write_kind"] = {"S": "governed"}  # ENC-TSK-S47-0B: stream filter key (markers write "marker")
    if not _VERSION_SEQ_AVAILABLE:
        return
    seq = allocate_version_seq(_get_ddb(), DYNAMODB_TABLE)
    item.update(version_seq_attr(seq))
    if _WA:
        _WA["version_seq"] = seq


def _stamp_governed_transact_updates(items: List[Dict]) -> List[Dict]:
    """ENC-TSK-S47-0B: add `write_kind = governed` to every `Update` entry of a TransactItems list built
    by the shared layer (relationship_store.build_archive_transact_updates), so a sticky marker is cleared
    in the same write. Done here, not in the layer, to avoid a layer republish."""
    for entry in items:
        upd = entry.get("Update")
        if not upd:
            continue
        expr = str(upd.get("UpdateExpression") or "")
        if expr.startswith("SET "):
            upd["UpdateExpression"] = "SET write_kind = :wk, " + expr[len("SET "):]
            upd["ExpressionAttributeValues"] = {**upd.get("ExpressionAttributeValues", {}), ":wk": {"S": "governed"}}
    return items


def _version_seq_update_parts() -> Tuple[str, Dict[str, Dict[str, str]]]:
    if not _VERSION_SEQ_AVAILABLE:
        # ENC-TSK-S47-0B: even without version_seq the write MUST clear a sticky write_kind=marker,
        # or the stream filter drops this governed MODIFY.
        return ", write_kind = :wa_wkind", {":wa_wkind": {"S": "governed"}}
    # ENC-TSK-S94: allocation stays HERE -- it is this module's long-standing seam
    # (the suites monkeypatch allocate_version_seq to count calls) and the number is
    # recorded on the write-attribution context below. Only the composition of
    # version_seq + feed_scope + write_kind is shared, through
    # sequenced_governed_write_clause; this function then adds tracker_mutation's own
    # attribution (S26-0A) and ack/projection markers (S28-0E) on top.
    seq = allocate_version_seq(_get_ddb(), DYNAMODB_TABLE)
    if sequenced_governed_write_clause is not None:
        expr, vals = sequenced_governed_write_clause(seq)
    else:  # pragma: no cover - only when neither layer nor bundle carries the rule
        expr, vals = version_seq_update_clause(seq)
        expr += ", write_kind = :vsq_wkind"
        vals = {**vals, ":vsq_wkind": {"S": "governed"}}
    if _WA:
        _WA["version_seq"] = seq
    cid, wtool = _WA.get("correlation_id"), _WA.get("write_tool")
    if expr and (cid or wtool):  # ENC-TSK-S26-0A: correlation_id + write_tool land on the item (SET, before any ADD)
        vals = dict(vals)
        if cid:
            expr += ", correlation_id = :wa_cid"
            vals[":wa_cid"] = {"S": cid}
        if wtool:
            expr += ", write_tool = :wa_tool"
            vals[":wa_tool"] = {"S": wtool}
    if expr:  # ENC-TSK-S28-0E: ack basis + projection marker, same UpdateItem as the write
        vals = dict(vals)
        # ENC-TSK-S94: write_kind is stamped by the sequencing rule above. Assigning
        # it again here would name one document path twice and DynamoDB would reject
        # the whole UpdateExpression ("Two document paths overlap").
        expr += ", t_ack = :wa_tack, projection_status = :wa_pstat"
        vals[":wa_tack"] = {"N": str(_wa_ack_now())}
        vals[":wa_pstat"] = {"S": "pending"}
    return expr, vals


def _sequencing_parts_or_governed() -> Tuple[str, Dict[str, Dict[str, str]]]:
    """_version_seq_update_parts(), but fail-open (ENC-TSK-S94 / ENC-ISS-908).

    Used by the three close sites this task sequenced: the escalation
    direct_state_override, the arc-walker code_only close and the human-override
    advance. Allocating a version_seq is a SEPARATE UpdateItem on the version_seq
    counter, and none of those three sites performs it inside the try/except that
    guards its own write -- the arc-walker in particular would let a counter
    ClientError escape its walk loop. A close must not fail because its sequence
    number could not be allocated, so on failure this returns a fragment that still
    stamps write_kind (keeping the DynamoDB-stream filters happy) and leaves the
    write unsequenced, exactly as it was before this task.

    The generic PATCH and the PWA legacy close keep calling
    _version_seq_update_parts directly: an allocation failure surfacing as a failed
    write is their long-standing contract and is not changed here.
    """
    try:
        return _version_seq_update_parts()
    except Exception:  # noqa: BLE001
        logger.exception(
            "[ENC-ISS-908] version_seq allocation failed; the write will be "
            "governed but UNSEQUENCED")
        return ", write_kind = :vsq_wkind", {":vsq_wkind": {"S": "governed"}}


def _mirror_version_seq_parts() -> Tuple[str, Dict[str, Dict[str, str]]]:
    """ENC-TSK-V41-0F (ENC-ISS-A21): a write mirrored onto ANOTHER record takes its own version_seq, or graph_sync skips it as stale.
    Unlike _version_seq_update_parts it leaves the write-attribution context alone, which belongs to the primary write. Fails open:
    the mirror is best-effort, and an unsequenced write is what it was before."""
    if _VERSION_SEQ_AVAILABLE and sequenced_governed_write_clause is not None:
        try:
            return sequenced_governed_write_clause(allocate_version_seq(_get_ddb(), DYNAMODB_TABLE))
        except Exception:  # noqa: BLE001
            logger.exception("[ENC-ISS-A21] version_seq allocation failed; mirrored write left unsequenced")
    return ", write_kind = :vsq_wkind", {":vsq_wkind": {"S": "governed"}}


def _update_sequenced(ddb: Any, **kwargs: Any) -> Any:
    """ENC-TSK-V41-0I: ``update_item`` for a write that changes a tracker record. It takes a new version_seq, or graph_sync (which
    skips a version it already holds) never shows the change. Fails open like _sequencing_parts_or_governed."""
    values = dict(kwargs.get("ExpressionAttributeValues") or {})
    values.pop(":wk", None)  # the sequencing clause stamps write_kind itself; naming it twice is rejected
    expr = re.sub(r"(?<=SET )write_kind = :wk, |, write_kind = :wk\b", "", kwargs["UpdateExpression"])
    clause, clause_values = _sequencing_parts_or_governed()
    set_part, *rest = re.split(r"(?= (?:ADD|REMOVE) )", expr, maxsplit=1)
    kwargs["UpdateExpression"] = set_part.rstrip() + clause + "".join(rest)
    kwargs["ExpressionAttributeValues"] = {**values, **clause_values}
    return ddb.update_item(**kwargs)


_CLOSED_AT_VALUE_KEY = ":cl_at"


def _closed_at_set_parts(now: str) -> Tuple[str, Dict[str, Dict[str, str]]]:
    """ENC-TSK-S96-0A (ENC-PLN-108 W1.1) -- the single closed_at stamping rule.

    Returns ``(set_fragment, values)`` where ``set_fragment`` is APPENDABLE: it
    begins with ``", "`` and is meant to be concatenated onto an existing ``SET``
    clause. ``closed_at`` holds the transition time of the MOST RECENT close;
    ``closed_count`` already records how many times a task has closed
    (DOC-B8285D689DAC section 1).

    Caller contract -- the same three rules the sequencing fragment carries, for
    the same reasons:

      1. Append INSIDE the ``SET`` clause and BEFORE any ``ADD`` clause. A ``SET``
         assignment placed after ``" ADD ..."`` is invalid UpdateExpression syntax
         (ENC-TSK-P49, where every governed task close failed on that ordering).
      2. Call it only when the write actually lands ``status = closed`` on a
         ``task``. The field is defined on ``tracker.task``; other record types
         close without it, exactly as they carry no ``closed_count``.
      3. Do NOT call it when the caller's own payload already assigns
         ``closed_at``. DynamoDB rejects an expression naming one document path
         twice, and ``_render_update_expression`` raises the same defect in-process
         (ENC-ISS-759).

    Rule 3 is not hypothetical. ``closed_at`` is deliberately absent from
    ``_RESERVED_OVERRIDE_PATHS``, so an io-approved escalation may supply it
    through ``field_values`` for a task whose close time the backfill could not
    establish -- the route ruling D-21 depends on. The escalation applier therefore
    stamps only when ``field_values`` is silent, which keeps D-21's route open and
    keeps the overlap guard meaningful (DOC-B8285D689DAC section 2).
    """
    return ", closed_at = %s" % _CLOSED_AT_VALUE_KEY, {
        _CLOSED_AT_VALUE_KEY: {"S": now},
    }


def _get_events():
    global _events_client
    if _events_client is None:
        _events_client = boto3.client("events")
    return _events_client


_sns_client = None


def _get_sns():
    global _sns_client
    if _sns_client is None:
        _sns_client = boto3.client("sns", region_name=DYNAMODB_REGION)
    return _sns_client


def _notify_escalation_event(kind: str, escalation_id: str, target_record_id: str,
                             mutation_type: str, session_id: str, note: str = "",
                             project_id: str = "") -> None:
    """§5.8 io notification: best-effort SNS publish, failure-isolated by contract.

    An SNS error (or an unset topic ARN) is logged and swallowed — notification
    must never fail the escalation write. Subject is [ESCALATION]-prefixed for
    inbox routing; expected volume is tens/month, inside the SNS email free
    tier (sub-dollar budget).
    """
    if not ESCALATION_ALERTS_TOPIC_ARN:
        logger.info("escalation notify skipped (%s %s): ESCALATION_ALERTS_TOPIC_ARN unset",
                    kind, escalation_id)
        return
    try:
        lines = [
            f"Escalation {kind}: {escalation_id}",
            f"Target: {target_record_id}",
            f"Mutation: {mutation_type}",
            f"Requested by: {session_id}",
        ]
        if note:
            lines.append(f"Note: {note[:500]}")
        lines.append("Review queue: PWA menu → Escalations")
        _get_sns().publish(
            TopicArn=ESCALATION_ALERTS_TOPIC_ARN,
            Subject=f"[ESCALATION] {kind}: {escalation_id} ({mutation_type})"[:100],
            Message="\n".join(lines),
            # DVP-TSK-A23: the coordination_api push sender filters on these; the
            # email subscription ignores attributes, so Subject/Message are unchanged.
            MessageAttributes={
                "category": {"DataType": "String", "StringValue": "escalation"},
                "escalation_event": {"DataType": "String", "StringValue": str(kind)},
                "escalation_id": {"DataType": "String", "StringValue": str(escalation_id)},
                "project_id": {"DataType": "String", "StringValue": str(project_id or "")},
            },
        )
    except Exception as exc:  # noqa: BLE001 — §5.8 failure isolation
        logger.error("escalation notify failed (%s %s): %s", kind, escalation_id, exc)


# ---------------------------------------------------------------------------
# Serialization helpers
# ---------------------------------------------------------------------------

def _now_z() -> str:
    return dt.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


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


def _normalize_write_source(body: dict, claims: Optional[Dict[str, Any]] = None) -> Dict[str, str]:
    """Normalize write_source payload from PWA and MCP clients.

    Supports both nested write_source maps and legacy top-level provider fields.
    When JWT claims are available, defaults provider to claims.sub for user-attributed writes.
    """
    if not isinstance(body, dict):
        return {
            "channel": "mutation_api",
            "provider": "",
            "dispatch_id": "",
            "coordination_request_id": "",
        }

    raw_ws = body.get("write_source")
    ws = raw_ws if isinstance(raw_ws, dict) else {}
    auth_mode = str(claims.get("auth_mode", "")) if isinstance(claims, dict) else ""

    channel = str(ws.get("channel") or "").strip()
    if not channel:
        channel = "mcp_server" if auth_mode == "internal-key" else "mutation_api"

    provider = str(ws.get("provider") or body.get("provider") or "").strip()
    if not provider and isinstance(claims, dict):
        provider = str(claims.get("sub") or "").strip()

    dispatch_id = str(ws.get("dispatch_id") or body.get("dispatch_id") or "").strip()
    coordination_request_id = str(
        ws.get("coordination_request_id") or body.get("coordination_request_id") or ""
    ).strip()

    normalized = {
        "channel": channel,
        "provider": provider,
        "dispatch_id": dispatch_id,
        "coordination_request_id": coordination_request_id,
    }
    body["write_source"] = normalized
    return normalized


def _build_write_source(body: dict) -> Dict[str, Any]:
    """Build a structured write_source map for DynamoDB attribution."""
    ws = _normalize_write_source(body)
    return {
        "M": {
            "channel": _ser_s(ws.get("channel", "mutation_api")),
            "provider": _ser_s(ws.get("provider", "")),
            "dispatch_id": _ser_s(ws.get("dispatch_id", "")),
            "coordination_request_id": _ser_s(ws.get("coordination_request_id", "")),
            "timestamp": _ser_s(_now_z()),
        }
    }


def _write_source_note_suffix(body: dict) -> str:
    """Build optional suffix for last_update_note with provider context."""
    ws = _normalize_write_source(body)
    provider = ws.get("provider", "")
    dispatch_id = ws.get("dispatch_id", "")
    parts = []
    if provider:
        parts.append(f"provider={provider}")
    if dispatch_id:
        parts.append(f"dispatch={dispatch_id}")
    return f" [{', '.join(parts)}]" if parts else ""


def _is_conditional_check_failed(exc: Exception) -> bool:
    if not isinstance(exc, ClientError):
        return False
    return exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException"

# ---------------------------------------------------------------------------
# ENC-TSK-S28-0D: atomic governed commit. One TransactWriteItems carries the
# record write, an audit item (pk `audit#<record_id>`, sk `<iso_ts>#<cid>`),
# the ID counter (tracker create only) and, when the caller sent an
# Idempotency-Key, a 24 h marker (`idem#<project>#<key>`) holding the exact
# receipt. Duplicated per Lambda (stdlib only, no shared layer change).
# Audit/marker rows deliberately carry no record_type / feed_scope /
# updated_at / version-seq GSI keys, so no GSI or feed projection sees them.
# ---------------------------------------------------------------------------
_S28_IDEM_TTL_SECONDS = 24 * 3600
_S28_COUNTER_RETRIES = 3
_S28_FAULT_MODES = ("before_commit", "cancel_commit")
_S28_PK = "project_id"  # table hash-key attribute name
_S28_SK = "record_id"  # table range-key attribute name ("" when the table is hash-only)


def _s28_key(pk: str, sk: str) -> Dict[str, Dict[str, str]]:
    """Table key for an audit/marker row. Hash-only tables fold the sort key into the hash value."""
    if _S28_SK:
        return {_S28_PK: {"S": pk}, _S28_SK: {"S": sk}}
    return {_S28_PK: {"S": f"{pk}#{sk}" if sk else pk}}


class _WriteFaultInjected(Exception):
    """WRITE_FAULT_INJECT=before_commit: raised after prechecks, before the transaction."""


class _IdemReplay(Exception):
    """A concurrent or earlier request already committed this Idempotency-Key."""

    def __init__(self, receipt: str):
        super().__init__("idempotent replay")
        self.receipt = receipt


def _wf_mode() -> str:
    mode = os.environ.get("WRITE_FAULT_INJECT", "").strip().lower()
    return mode if mode in _S28_FAULT_MODES else ""


def _wf_before_commit() -> None:
    if _wf_mode() == "before_commit":
        if _WA:
            _WA["extra"]["fault_inject"] = "before_commit"  # surfaces on the [WRITE-AUDIT] line (outcome=error)
        raise _WriteFaultInjected("WRITE_FAULT_INJECT=before_commit")


def _s28_receipt_hash(body: str) -> str:
    return hashlib.sha256(str(body).encode("utf-8")).hexdigest()


def _s28_idem_key(body: Optional[Dict] = None) -> str:
    key = str((body or {}).get("idempotency_key") or "").strip()
    return key or str(_WA.get("idempotency_key") or "").strip()


def _s28_txn_codes(exc: Exception) -> Optional[List[str]]:
    """Per-item cancellation codes (aligned with TransactItems) or None if exc is not a txn cancel."""
    if not isinstance(exc, ClientError) or exc.response.get("Error", {}).get("Code") != "TransactionCanceledException":
        return None
    return [str(r.get("Code") or "") for r in (exc.response.get("CancellationReasons") or [])]


def _s28_audit_put(table: str, kind: str, project_id: str, record_id: str, status: int,
                   receipt_hash: str, provider: str = "") -> Dict:
    ts = dt.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    cid = str(_WA.get("correlation_id") or "")
    item: Dict[str, Any] = {
        **_s28_key(f"audit#{record_id}", f"{ts}#{cid or _WA.get('request_id') or 'none'}"),
        "audit_type": {"S": kind},
        "target_project_id": {"S": project_id},
        "target_record_id": {"S": record_id},
        "attempt_outcome": {"S": "success"},  # only committed writes reach the table; failures log via [WRITE-AUDIT]
        "http_status": {"N": str(int(status))},
        "receipt_hash": {"S": receipt_hash},
        "audited_at": {"S": ts},
    }
    for attr, val in (("correlation_id", cid), ("write_tool", _WA.get("write_tool")), ("provider", provider),
                      ("request_id", _WA.get("request_id")), ("idempotency_key", _WA.get("idempotency_key"))):
        if val:
            item[attr] = {"S": str(val)}
    if _WA.get("version_seq") is not None:
        item["version_seq"] = {"N": str(_WA["version_seq"])}
    return {"Put": {"TableName": table, "Item": item}}


def _s28_marker_key(project_id: str, key: str) -> Dict[str, Dict[str, str]]:
    return _s28_key(f"idem#{project_id}#{key}", "marker")


def _s28_marker_put(table: str, project_id: str, key: str, target_id: str, kind: str, status: int,
                    receipt: str, receipt_hash: str) -> Dict:
    exp = int(time.time()) + _S28_IDEM_TTL_SECONDS
    item = dict(_s28_marker_key(project_id, key))
    item.update({
        "marker_type": {"S": kind}, "target_record_id": {"S": target_id},
        "http_status": {"N": str(int(status))}, "receipt": {"S": receipt}, "receipt_hash": {"S": receipt_hash},
        "ttl": {"N": str(exp)},  # DynamoDB TTL attribute (01-data.yaml); expiry is also enforced on read
        "expires_at": {"S": dt.datetime.utcfromtimestamp(exp).strftime("%Y-%m-%dT%H:%M:%SZ")},
        "created_epoch": {"N": str(int(time.time()))},
    })
    return {"Put": {
        "TableName": table, "Item": item,
        "ConditionExpression": f"attribute_not_exists({_S28_PK}) OR #ttl < :s28now",
        "ExpressionAttributeNames": {"#ttl": "ttl"},
        "ExpressionAttributeValues": {":s28now": {"N": str(int(time.time()))}},
    }}


def _s28_idem_lookup(table: str, project_id: str, key: str) -> Optional[str]:
    """Stored receipt (exact response body) for a live marker, else None. Fails open on read errors."""
    if not key:
        return None
    try:
        item = _get_ddb().get_item(TableName=table, Key=_s28_marker_key(project_id, key), ConsistentRead=True).get("Item")
    except Exception as exc:  # noqa: BLE001
        logger.warning("[S28-0D] idempotency marker read failed (proceeding): %s", exc)
        return None
    if not item:
        return None
    if int((item.get("ttl") or {}).get("N", "0") or 0) < int(time.time()):
        return None
    return (item.get("receipt") or {}).get("S")


def _s28_replay_response(receipt: str) -> Dict:
    if _WA:
        _WA["extra"]["idempotent_replay"] = True
    return {
        "statusCode": 200,
        "headers": {**_cors_headers(), "Content-Type": "application/json", "idempotent_replay": "true"},
        "body": receipt,
    }


def _s28_commit(table: str, items: List[Dict]) -> Any:
    """Run one TransactWriteItems; honors WRITE_FAULT_INJECT=cancel_commit (always-false ConditionCheck)."""
    items = list(items)
    if _wf_mode() == "cancel_commit":
        items.append({"ConditionCheck": {
            "TableName": table, "Key": _s28_key("fault#cancel_commit", "x"),
            "ConditionExpression": f"attribute_exists({_S28_PK}) AND attribute_not_exists({_S28_PK})",
        }})
        if _WA:
            _WA["extra"]["fault_inject"] = "cancel_commit"
    t0 = time.perf_counter()
    try:
        return _get_ddb().transact_write_items(TransactItems=items)
    finally:
        if _WA:
            _WA["t"]["t_commit_ms"] = _WA["t"].get("t_commit_ms", 0.0) + (time.perf_counter() - t0) * 1000
            _WA["extra"].update({"atomic_commit": True, "txn_items": len(items), "ddb_txn_ops": 1})



# ---------------------------------------------------------------------------
# SCI enforcement gate (ENC-ISS-441 Phase 3 / ENC-TSK-J93)
#
# Agent-origin mutations — requests presenting a minted ENC-SES-NNN id as
# write_source.provider — must carry a valid Session Claim ID (`sci` in the
# request body). SCI tokens are minted by coordination_api agent.claim
# (ENC-TSK-J92) into CHECKOUT_TOKENS_TABLE. Non-agent identities (github,
# system:arc-walker, Cognito subs/usernames, coordination_dispatch, ...) are
# out of gate scope and pass through unchanged, as do requests bearing
# X-Checkout-Service-Key: the checkout_service runs the same gate at its own
# edge (ENC-FTR-037 chain) and does not forward `sci` downstream.
# ---------------------------------------------------------------------------

# ENC-ISS-441 Ph3 ship date; sessions created before this instant are
# grandfathered and mutate without an SCI. Deliberately a module-level
# constant, NOT an env var — out-of-band env vars get stripped by full-env
# deploys (PLN-047 / ENC-LSN-053 Sev1 class).
SCI_ENFORCEMENT_EPOCH = "2026-07-02T12:00:00Z"

# ENC-ISS-441 / ENC-TSK-J96: terminal-state retirement nudge (part 3 of the io-designed
# session retirement lifecycle). Injected verbatim into terminal-state success envelopes;
# the acting agent either retires its session autonomously (scope exhausted) or surfaces
# the prompt to io. Exact io-specified text from the ENC-ISS-441 worklog.
RETIREMENT_PROMPT = (
    "Prompt the user if this session can now be retired, or retire the session if it "
    "is certain that the full scope of the current session assignment is complete."
)

# Final lifecycle states per record type (io design decision on ENC-ISS-441: task closed,
# issue closed, feature production/deprecated, plan complete). 'superseded' is set only by
# the supersession op, not a direct status write, so it never reaches this map.
_TERMINAL_STATUSES_BY_TYPE = {
    "task": {"closed"},
    "issue": {"closed"},
    "feature": {"production", "deprecated"},
    "plan": {"complete"},
}


def _is_terminal_transition(record_type: Any, value: Any) -> bool:
    """True when a status write lands a record in its final lifecycle state (ENC-TSK-J96)."""
    return (
        str(value or "").strip().lower()
        in _TERMINAL_STATUSES_BY_TYPE.get(str(record_type or "").strip().lower(), set())
    )


# J92 token shape: pk = "SCI-{uuid4_hex}"
_SCI_TOKEN_RE = re.compile(r"^SCI-[0-9a-f]{32}$")
# ENC-ISS-953: a presented SCI is a live credential; no log line and no refusal text repeats one.
_SCI_SHAPED_RE = re.compile(r"SCI-[0-9a-fA-F]{32}")


def _redact_sci(text: Any) -> str:
    return _SCI_SHAPED_RE.sub("[sci removed]", str(text))
# I37 minted session ids: ENC-SES-NNN (base-36, uppercase)
_AGENT_SESSION_ID_RE = re.compile(r"^ENC-SES-[0-9A-Z]+$")

_SCI_REMEDIATION = (
    "Obtain a Session Claim ID via coordination agent.claim (register->claim "
    "handshake, ENC-FTR-117 / ENC-ISS-441) and pass it as 'sci' on this request."
)


def _sci_error(failure_mode: str, message: str) -> Dict:
    """Build the 403 rejection envelope for an SCI gate failure (ENC-ISS-441)."""
    message = _redact_sci(message)
    logger.warning("[ERROR] SCI gate rejection (%s): %s", failure_mode, message)
    return _error(
        403,
        f"{message} {_SCI_REMEDIATION}",
        code="SCI_REQUIRED",
        sci_failure_mode=failure_mode,
        remediation=_SCI_REMEDIATION,
    )


def _lookup_sci(sci_id: str) -> Optional[Dict]:
    """Look up the full SCI token item (J92 shape) from the checkout-tokens table."""
    try:
        resp = _get_ddb().get_item(
            TableName=CHECKOUT_TOKENS_TABLE,
            Key={"pk": {"S": sci_id}},
        )
    except Exception as exc:
        logger.warning("SCI token lookup failed: %s", _redact_sci(exc))
        return None
    item = resp.get("Item")
    if not item:
        return None
    ttl_raw = item.get("ttl", {}).get("N")
    try:
        ttl_val = int(float(ttl_raw)) if ttl_raw is not None else 0
    except (TypeError, ValueError):
        ttl_val = 0
    return {
        "token_id": item.get("pk", {}).get("S", ""),
        "token_type": item.get("token_type", {}).get("S", ""),
        "session_id": item.get("session_id", {}).get("S", ""),
        "revoked": bool(item.get("revoked", {}).get("BOOL", False)),
        "ttl": ttl_val,
    }


class SessionReadUnavailable(Exception):
    """The agent-sessions read itself failed (permission, throttle, network): not 'no such session'.

    ENC-TSK-T66-0J: gamma's role could not read agent-sessions-gamma, and the lookup's None for 'could not read'
    was taken as 'session not live' by the delivery-lease code (live 2026-12-23 08:44:02Z)."""


def _read_agent_session(session_id: str) -> Optional[Dict]:
    """Fetch an agent-session record (ENC-FTR-117 store; key session_id).

    Returns None only when the session does not exist. A failed read raises SessionReadUnavailable, so a caller that
    must tell 'missing' from 'unreadable' can."""
    try:
        resp = _get_ddb().get_item(
            TableName=AGENT_SESSIONS_TABLE,
            Key={"session_id": {"S": session_id}},
        )
    except Exception as exc:
        logger.warning("Agent-session lookup failed for %s: %s", session_id, exc)
        raise SessionReadUnavailable(type(exc).__name__) from exc
    item = resp.get("Item")
    if not item:
        return None
    return {
        "session_id": item.get("session_id", {}).get("S", ""),
        "created_at": item.get("created_at", {}).get("S", ""),
        "status": item.get("status", {}).get("S", ""),
    }


def _get_agent_session(session_id: str) -> Optional[Dict]:
    """The SCI gate's read (and every older caller): a failed read is None, exactly as before, so the gate
    keeps failing closed ('unknown_session'). Callers that must tell a failed read from a missing session use
    _read_agent_session."""
    try:
        return _read_agent_session(session_id)
    except SessionReadUnavailable:
        return None


def _touch_session_activity(session_id: str) -> None:
    """Refresh the session's last_activity_at + updated_at heartbeat (J83 pattern,
    extended by ENC-TSK-L35 to also stamp ``updated_at`` so the SES record's
    updated-time bumps on every session-requiring call, matching the
    updated_at convention every other tracker record type already exposes).

    Conditional on the session still being live (allocated/claimed); a retired
    or vanished session is a silent no-op — the touch must NEVER fail the
    mutation it rides on (ENC-ISS-441 / ENC-TSK-J93).
    """
    try:
        _get_ddb().update_item(
            TableName=AGENT_SESSIONS_TABLE,
            Key={"session_id": {"S": session_id}},
            UpdateExpression="SET last_activity_at = :now, updated_at = :now",
            ConditionExpression=(
                "attribute_exists(session_id) AND (#st = :allocated OR #st = :claimed)"
            ),
            ExpressionAttributeNames={"#st": "status"},
            ExpressionAttributeValues={
                ":now": {"S": _now_z()},
                ":allocated": {"S": "allocated"},
                ":claimed": {"S": "claimed"},
            },
        )
    except Exception as exc:  # noqa: BLE001 — touch is best-effort by contract
        if _is_conditional_check_failed(exc):
            logger.info(
                "[INFO] last_activity_at touch skipped for %s (session not live)",
                session_id,
            )
        else:
            logger.warning(
                "[ERROR] last_activity_at touch failed for %s (continuing): %s",
                session_id, exc,
            )


def _validate_sci_gate(session_id: str, sci: Any) -> Optional[Dict]:
    """SCI enforcement gate (ENC-ISS-441 Phase 3 / ENC-TSK-J93).

    Callers invoke this only when ``session_id`` matches _AGENT_SESSION_ID_RE.
    Returns None when the mutation may proceed (grandfathered session or valid
    SCI), else the 403 rejection response naming the specific failure mode.

    ENC-TSK-L35: the session heartbeat/updated_at touch now happens in
    ``_sci_gate_for_request`` (the sole caller) BEFORE this function runs, so
    it fires unconditionally — including for grandfathered sessions and
    checkout-service-exempt requests that never reach this function at all.
    """
    # Step 1: the session must exist — a fabricated ENC-SES id must not bypass
    # the gate (fail closed).
    session = _get_agent_session(session_id)
    if session is None:
        return _sci_error(
            "unknown_session",
            f"Agent session '{session_id}' is not a registered session; "
            "mutation rejected (fail-closed).",
        )

    # Step 2: grandfather epoch gate — sessions created before the Phase 3
    # ship instant pass without an SCI (skip token validation entirely).
    # created_at uses the shared "%Y-%m-%dT%H:%M:%SZ" format, so lexicographic
    # comparison is a correct chronological compare (see agent_id_alloc).
    created_at = str(session.get("created_at") or "").strip()
    if created_at and created_at < SCI_ENFORCEMENT_EPOCH:
        return None

    # Step 3: token validation.
    sci_id = str(sci or "").strip()
    if not sci_id:
        return _sci_error(
            "missing_sci",
            f"Agent session '{session_id}' presented no Session Claim ID (sci); "
            "agent-origin mutations require a valid SCI.",
        )
    if not _SCI_TOKEN_RE.match(sci_id):
        return _sci_error(
            "unknown_sci",
            f"'{sci_id}' is not a valid Session Claim ID "
            "(expected format SCI-{32 hex chars}).",
        )
    token = _lookup_sci(sci_id)
    if token is None:
        return _sci_error(
            "unknown_sci",
            f"Session Claim ID '{sci_id}' is not recognized.",
        )
    if token.get("token_type") != "SCI":
        return _sci_error(
            "wrong_token_type",
            f"Token '{sci_id}' has token_type '{token.get('token_type')}'; "
            "only SCI tokens authorize agent-origin mutations.",
        )
    if token.get("revoked"):
        return _sci_error(
            "revoked_sci",
            f"Session Claim ID '{sci_id}' has been revoked.",
        )
    # DynamoDB native TTL deletion may lag, so also enforce expiry here.
    if int(token.get("ttl") or 0) <= int(time.time()):
        return _sci_error(
            "expired_sci",
            f"Session Claim ID '{sci_id}' has expired.",
        )
    if token.get("session_id") != session_id:
        return _sci_error(
            "session_mismatch",
            f"Session Claim ID '{sci_id}' is bound to session "
            f"'{token.get('session_id')}', not '{session_id}'.",
        )

    # Valid SCI. The heartbeat/updated_at touch already ran at
    # _sci_gate_for_request entry (ENC-TSK-L35), so no further touch here.
    return None


def _sci_gate_for_request(body: Dict, event: Optional[Dict]) -> Optional[Dict]:
    """Run the SCI gate for a mutation request when it is agent-origin.

    Agent-origin means write_source.provider is a minted ENC-SES id. Everything
    else — internal-key writes under legacy providers (github, user, ...),
    Cognito writes (provider defaults to claims.sub), EventBridge/system writes
    (system:arc-walker) — is out of gate scope and passes through unchanged.
    Requests bearing X-Checkout-Service-Key are exempt: checkout_service runs
    the identical gate at its own edge and the ENC-FTR-037 chain does not
    forward `sci` (same trust model / rollout semantics as the FTR-037 status
    gate, including permissive mode while CHECKOUT_SERVICE_KEY is unset).

    ENC-TSK-L35: every agent-origin session-requiring call reaching this
    function bumps the session's own last_activity_at/updated_at, UNCONDITIONALLY
    — before the checkout-service exemption and before any SCI/grandfather
    outcome — so the SES record's updated-time reflects every session-requiring
    call it makes across every record type routed through this shared
    mutation Lambda (task/issue/feature/lesson/plan/generation).
    """
    ws = _normalize_write_source(body)
    session_id = str(ws.get("provider", "")).strip()
    if not _AGENT_SESSION_ID_RE.match(session_id):
        return None
    _touch_session_activity(session_id)
    if _is_checkout_service_request(event):
        return None
    return _validate_sci_gate(session_id, body.get("sci"))


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

_jwks_cache: Dict[str, Any] = {}
_jwks_fetched_at: float = 0.0
_JWKS_TTL = 3600.0

# Project validation cache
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


def _extract_if_match(event: Optional[Dict]) -> Optional[str]:
    """Extract the If-Match header value (ENC-TSK-L47 revision-conflict contract).

    Returns the raw revision token as a string (quotes stripped per ETag convention),
    or None if the header is absent. Absence means "no concurrency check requested" —
    callers must preserve today's unconditional-write behavior in that case.
    """
    if not event:
        return None
    headers = event.get("headers") or {}
    raw = headers.get("if-match") or headers.get("If-Match")
    if raw is None:
        return None
    raw = str(raw).strip()
    if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
        raw = raw[1:-1]
    return raw or None


def _is_checkout_service_request(event: Optional[Dict]) -> bool:
    """Return True if request carries the CHECKOUT_SERVICE_KEY header (ENC-FTR-037).

    The checkout_service Lambda presents this key so tracker_mutation can allow
    status transitions that would otherwise be blocked for direct callers.
    If CHECKOUT_SERVICE_KEY is not configured, this gate is permissive (returns True)
    to allow graceful rollout before the key is deployed. So it decides nothing about a
    task status any more (ENC-TSK-U28-0I); that is _is_checkout_service_writer below.
    """
    if not CHECKOUT_SERVICE_KEY:
        # Key not yet configured — permissive mode until checkout_service is deployed
        return True
    if not event:
        return False
    headers = event.get("headers") or {}
    presented = (
        headers.get("x-checkout-service-key")
        or headers.get("X-Checkout-Service-Key")
        or ""
    )
    return bool(presented and presented == CHECKOUT_SERVICE_KEY)


def _is_checkout_service_writer(event: Optional[Dict]) -> bool:
    """ENC-TSK-U27-0B: who may write the scope fields, pass a scope latch and set the status
    of a task (ENC-TSK-U28-0I).

    The checkout service's direct invoke, marked by a top-level key of the event, or,
    while CHECKOUT_SERVICE_KEY is configured, a request that presents it. The shared
    internal key alone is neither. The older gate above is unchanged and does not decide
    this while the key is unset.
    """
    if (event or {}).get(component_scope.INTERNAL_CALLER_KEY) == component_scope.CHECKOUT_SERVICE_CALLER:
        return True
    return bool(CHECKOUT_SERVICE_KEY) and _is_checkout_service_request(event)


def _train_actor_error(refused: Optional[Tuple[int, str, str]], record_id: str) -> Optional[Dict]:
    if not refused:
        return None
    logger.warning("[TRAIN] refused record=%s: %s", record_id, refused[2])
    return _error(refused[0], refused[2], code=refused[1], record_id=record_id, rule_citation="ENC-TSK-V49 / DOC-90586B972525 section 3.3.3")


def _train_actor_name_refusal(body: Any, event: Optional[Dict], record_id: str, *, allowed: bool = False) -> Optional[Dict]:
    """ENC-TSK-V49: the reserved train name is refused to every caller but the checkout service, and to that one on every
    write but the two that ``allowed`` marks: a task's status and a task's worklog. train_actor.py decides those."""
    if not train_actor.claims_to_be(body) or (allowed and (event or {}).get(component_scope.INTERNAL_CALLER_KEY) == component_scope.CHECKOUT_SERVICE_CALLER):
        return None
    return _train_actor_error((403, "TRAIN_ACTOR_REFUSED", f"'{train_actor.ACTOR}' is a reserved name. The checkout service alone uses it, and only for the status and the worklog of a task on a train."), record_id)


def _train_read_error() -> Dict:
    return _error(503, "The train record could not be read, so nothing was written. Try again.", code="TRAIN_READ_FAILED", retryable=True)


def _scope_field_refusal(field: str) -> Dict:
    return _error(
        400,
        (
            f"Field '{field}' is written by the checkout service only. It records the component "
            f"scope of a task and is not writable via tracker.set / tracker.create."
        ),
        code="RESERVED_FIELD",
        field=field,
        reason="checkout_service_only",
        rule_citation="ENC-TSK-U27-0B / DOC-BAB9E188BDBD section 7",
    )


# ENC-TSK-U28-0P: who holds a task. Only the checkout and release branch of _handle_update_field writes these.
_TASK_HOLDER_FIELDS = frozenset({
    "active_agent_session_id", "active_agent_session_parent", "checkout_state",
    "checked_out_by", "checked_out_at", "checked_in_by", "checked_in_at",
})


def _task_holder_refusal(
    record_id: str, field: str, event: Optional[Dict], claims: Optional[Dict]
) -> Optional[Dict]:
    """ENC-TSK-U28-0P: who may change the holder of a task, the same rule as for its status (ENC-TSK-U28-0I).

    The checkout service asks for the holder's claim; the tracker cannot. So a checkout or a release comes from
    that service or from a signed-in person, and the fields that record the holder come from no caller at all.
    """
    if field in _TASK_HOLDER_FIELDS:
        return _error(
            400,
            f"Field '{field}' records who holds a task. It is written by checkout and release and is not "
            "writable via tracker.set.",
            code="RESERVED_FIELD",
            field=field,
            reason="server_side_only",
            rule_citation="ENC-TSK-U28-0P",
        )
    if field != "active_agent_session" or _is_checkout_service_writer(event) or _is_person(claims):
        return None
    return _error(
        403,
        "A task is checked out and released with checkout.task and checkout.release (the checkout service), "
        "or by a signed-in person. Nothing was changed.",
        code="CHECKOUT_SERVICE_REQUIRED",
        field=field,
        record_id=record_id,
        record_type="task",
    )


def _extract_token(event: Dict) -> Optional[str]:
    """Extract enceladus_id_token from Cookie header or API Gateway v2 cookies."""
    headers = event.get("headers") or {}
    cookie_parts = []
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


def _write_origins() -> set:
    """Origins that may write on a cookie session (ENC-TSK-U19)."""
    return cookie_write_guard.allowed_origins(
        CORS_ORIGIN, os.environ.get("CORS_ORIGIN"), os.environ.get("APP_BASE_URL"),
        os.environ.get("HUB_SHELL_ORIGINS"))


def _cookie_write_refusal(event: Dict) -> Optional[Dict]:
    """ENC-TSK-U19 / ENC-ISS-963: refuse a cross-site forged write on the session cookie, or None."""
    method = (
        (event.get("requestContext") or {}).get("http", {}).get("method") or event.get("httpMethod", ""))
    refused = cookie_write_guard.check(method, event.get("headers"), _write_origins(), True)
    if refused is None:
        return None
    status, reason, message = refused
    logger.warning("cookie write refused method=%s reason=%s", method, reason)
    return _error(status, message, reason=reason, code="INVALID_INPUT" if status == 415 else "PERMISSION_DENIED")


@_wa_timed("t_auth_ms")
def _authenticate(event: Dict, required_scopes: Optional[List[str]] = None) -> Tuple[Optional[Dict], Optional[Dict]]:
    """Authenticate via internal API key or Cognito JWT.

    Returns (claims, None) on success or (None, error_response) on failure.
    """
    headers = event.get("headers") or {}

    # Try internal API key first
    internal_key = (
        headers.get("x-coordination-internal-key")
        or headers.get("X-Coordination-Internal-Key")
        or ""
    )
    if internal_key and COORDINATION_INTERNAL_API_KEYS and internal_key in COORDINATION_INTERNAL_API_KEYS:
        if not _internal_key_has_scopes(internal_key, required_scopes):
            return None, _error(403, "Forbidden: internal key scope is insufficient for this operation.")
        return {"auth_mode": "internal-key"}, None

    # Fall back to Cognito JWT
    token = _extract_token(event)
    if not token:
        return None, _error(401, "Authentication required. Please sign in or provide API key.")
    try:
        claims = _verify_token(token)
        # ENC-TSK-U19: this branch is the session cookie; the internal key returned above.
        refused = _cookie_write_refusal(event)
        return (None, refused) if refused else (claims, None)
    except ValueError as exc:
        logger.warning("auth failed: %s", exc)
        return None, _error(401, str(exc))


# ---------------------------------------------------------------------------
# Project validation (fail-open)
# ---------------------------------------------------------------------------

@_wa_timed("t_validate_ms")
def _validate_project_exists(project_id: str) -> Optional[str]:
    global _project_cache, _project_cache_at
    now = time.time()
    if (now - _project_cache_at) >= _PROJECT_CACHE_TTL:
        _project_cache = {}
        _project_cache_at = now
    if project_id in _project_cache:
        return None if _project_cache[project_id] else (
            f"Project '{project_id}' is not registered."
        )
    try:
        ddb = _get_ddb()
        resp = ddb.get_item(
            TableName=PROJECTS_TABLE,
            Key={"project_id": {"S": project_id}},
            ProjectionExpression="project_id",
        )
        exists = "Item" in resp
        _project_cache[project_id] = exists
        if not exists:
            return f"Project '{project_id}' is not registered."
        return None
    except Exception as exc:
        logger.warning("project validation failed (fail-open): %s", exc)
        return None


def _get_project_prefix(project_id: str) -> Optional[str]:
    """Get prefix for a project from the projects table."""
    try:
        ddb = _get_ddb()
        resp = ddb.get_item(
            TableName=PROJECTS_TABLE,
            Key={"project_id": {"S": project_id}},
            ProjectionExpression="prefix",
        )
        item = resp.get("Item")
        if item:
            return item.get("prefix", {}).get("S")
        return None
    except Exception:
        return None


def _parse_github_url(url: str) -> Tuple[Optional[str], Optional[str]]:
    """Parse owner and repo from a GitHub URL like https://github.com/OWNER/REPO."""
    m = re.match(r'https?://github\.com/([^/]+)/([^/]+?)(?:\.git)?$', url)
    if m:
        return m.group(1), m.group(2)
    return None, None


def _resolve_github_repo(project_id: str) -> Tuple[Optional[str], Optional[str]]:
    """Resolve the GitHub owner/repo for a project from the projects table.

    Checks the project's ``repo`` field first. If absent, checks the parent
    (one level), then children that list this project as parent.

    Returns (owner, repo) or (None, None) if unresolvable.
    """
    try:
        ddb = _get_ddb()
        resp = ddb.get_item(
            TableName=PROJECTS_TABLE,
            Key={"project_id": {"S": project_id}},
            ProjectionExpression="repo, parent",
        )
        item = resp.get("Item")
        if not item:
            return None, None

        repo_url = item.get("repo", {}).get("S", "")
        if repo_url:
            return _parse_github_url(repo_url)

        # Walk up to parent (one level)
        parent_id = item.get("parent", {}).get("S", "")
        if parent_id:
            try:
                resp2 = ddb.get_item(
                    TableName=PROJECTS_TABLE,
                    Key={"project_id": {"S": parent_id}},
                    ProjectionExpression="repo",
                )
                item2 = resp2.get("Item")
                if item2:
                    repo_url2 = item2.get("repo", {}).get("S", "")
                    if repo_url2:
                        return _parse_github_url(repo_url2)
            except Exception as exc:
                logger.warning("Failed to look up parent project '%s': %s", parent_id, exc)

        # Check children that list this project as parent
        try:
            scan_resp = ddb.scan(
                TableName=PROJECTS_TABLE,
                FilterExpression="parent = :pid",
                ExpressionAttributeValues={":pid": {"S": project_id}},
                ProjectionExpression="repo",
            )
            for child in scan_resp.get("Items", []):
                child_repo = child.get("repo", {}).get("S", "")
                if child_repo:
                    return _parse_github_url(child_repo)
        except Exception as exc:
            logger.warning("Failed to scan child projects for '%s': %s", project_id, exc)

        return None, None
    except Exception as exc:
        logger.warning("Failed to resolve GitHub repo for project '%s': %s", project_id, exc)
        return None, None


# ---------------------------------------------------------------------------
# DynamoDB helpers
# ---------------------------------------------------------------------------

def _build_key(project_id: str, record_type: str, record_id: str) -> Dict[str, Dict]:
    """Build the DynamoDB primary key for a record."""
    prefix = _TYPE_SEG_TO_SK_PREFIX[record_type]
    sk = f"{prefix}#{record_id.upper()}"
    return {
        "project_id": {"S": project_id},
        "record_id": {"S": sk},
    }


def _get_record_full(project_id: str, record_type: str, record_id: str) -> Optional[Dict]:
    """GetItem with ConsistentRead. Returns full deserialized item or None."""
    ddb = _get_ddb()
    key = _build_key(project_id, record_type, record_id)
    resp = ddb.get_item(TableName=DYNAMODB_TABLE, Key=key, ConsistentRead=True)
    item = resp.get("Item")
    if item is None:
        return None
    return _deser_item(item)


# ENC-ISS-509: gamma runs its own physically-separate tracker table
# (devops-project-tracker-gamma per EnvironmentSuffix, infrastructure/cloudformation/
# 02-compute.yaml TrackerMutationFunction). It is seeded once and not continuously
# synced from the canonical governed table, so recently-created records (e.g. ones
# minted via the prod MCP connector moments ago) 404 on gamma's PWA detail route even
# though tracker.get resolves them fine against the canonical table. This is a
# read-only, GET-detail-only fallback: on a gamma-table miss, do a single GetItem
# against the canonical table so the detail page can render. Never used for writes
# or list/search — those keep gamma's isolated data plane untouched.
_CANONICAL_TRACKER_TABLE = "devops-project-tracker"


def _get_record_full_with_gamma_fallback(project_id: str, record_type: str, record_id: str) -> Optional[Dict]:
    """As _get_record_full, but on gamma a local miss falls back to a read-only
    GetItem against the canonical (prod) tracker table. No-op on prod (DYNAMODB_TABLE
    already equals _CANONICAL_TRACKER_TABLE there, so the fallback branch is skipped)."""
    item = _get_record_full(project_id, record_type, record_id)
    if item is not None:
        return item
    if DYNAMODB_TABLE == _CANONICAL_TRACKER_TABLE:
        return None
    try:
        ddb = _get_ddb()
        key = _build_key(project_id, record_type, record_id)
        resp = ddb.get_item(TableName=_CANONICAL_TRACKER_TABLE, Key=key, ConsistentRead=True)
        fallback_item = resp.get("Item")
    except ClientError as exc:
        logger.warning("[ISS-509] gamma canonical-table fallback read failed for %s: %s", record_id, exc)
        return None
    if fallback_item is None:
        return None
    logger.info("[ISS-509] gamma miss on %s; served from canonical table fallback", record_id)
    return _deser_item(fallback_item)


def _get_record_raw(project_id: str, record_type: str, record_id: str) -> Optional[Dict]:
    """GetItem with ConsistentRead. Returns raw DynamoDB item or None."""
    ddb = _get_ddb()
    key = _build_key(project_id, record_type, record_id)
    resp = ddb.get_item(TableName=DYNAMODB_TABLE, Key=key, ConsistentRead=True)
    return resp.get("Item")


def _classify_related_ids(related_ids: List[str]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for rid in related_ids:
        rid_u = rid.strip().upper()
        parts = rid_u.split("-")
        if len(parts) < 2:
            continue
        type_seg = parts[1]
        rtype = {"TSK": "task", "ISS": "issue", "FTR": "feature", "LSN": "lesson", "PLN": "plan"}.get(type_seg)
        if not rtype:
            continue
        field = f"related_{rtype}_ids"
        out.setdefault(field, []).append(rid_u)
    return out


# ---------------------------------------------------------------------------
# Sequence encoding (ENC-ISS-132: alphanumeric rollover after 999)
# ---------------------------------------------------------------------------

_SEQUENCE_CAPACITY = 3573  # 999 numeric + 2574 alphanumeric (A01-Z99)
_BASE36_CAPACITY = 46655   # ZZZ in base-36 (ENC-FTR-056)

_BASE36_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _b36_to_str(v: int) -> str:
    """Convert a base-36 value (0-46655) to a 3-char string. Internal helper."""
    r = []
    for _ in range(3):
        r.append(_BASE36_CHARS[v % 36])
        v //= 36
    return "".join(reversed(r))


def _str_to_b36(s: str) -> int:
    """Convert a 3-char base-36 string to an integer. Internal helper."""
    result = 0
    for ch in s:
        idx = _BASE36_CHARS.find(ch)
        if idx < 0:
            raise ValueError(f"Invalid base-36 character {ch!r} in sequence {s!r}")
        result = result * 36 + idx
    return result


def _is_legacy_pattern(s: str) -> bool:
    """Check if a 3-char string matches a legacy encoding pattern."""
    if s.isdigit():
        return True
    if len(s) == 3 and s[0].isalpha() and s[1:].isdigit():
        num = int(s[1:])
        if 1 <= num <= 99:
            return True
    return False


# Precompute the extended-range mapping table at module load time.
# Maps index (0-43081) -> base-36 value for non-legacy 3-char strings.
# Reverse map: base-36 value -> counter value (3574 + index).
_EXT_B36_TO_COUNTER: dict = {}  # base-36 int value -> counter int
_EXT_COUNTER_TO_B36: list = []  # index -> base-36 int value

def _init_extended_tables():
    idx = 0
    for v in range(46656):
        s = _b36_to_str(v)
        if not _is_legacy_pattern(s):
            _EXT_COUNTER_TO_B36.append(v)
            _EXT_B36_TO_COUNTER[v] = 3574 + idx
            idx += 1

_init_extended_tables()


def _encode_base36(n: int) -> str:
    """Encode a non-negative integer into a 3-char sequence (ENC-FTR-056).

    Encoding scheme preserves backward compatibility:
    - 0-999:     zero-padded decimal ('000'-'999') — matches legacy format
    - 1000-3573: legacy alphanumeric ('A01'-'Z99') — matches legacy format
    - 3574-46655: mapped to non-legacy 3-char base-36 strings via lookup table

    Total capacity: 46,656 per record type per project.
    >=46656 -> ValueError (capacity exhausted)
    """
    if n < 0:
        raise ValueError(f"Counter must be >= 0, got {n}")
    if n > _BASE36_CAPACITY:
        raise ValueError(
            f"Base-36 capacity exhausted at counter {n}. "
            f"Maximum is {_BASE36_CAPACITY} per record type per project."
        )
    # Legacy numeric range: 0-999
    if n <= 999:
        return str(n).zfill(3)
    # Legacy alphanumeric range: 1000-3573
    offset = n - 1000
    letter_index = offset // 99
    number = (offset % 99) + 1
    if letter_index <= 25:
        return chr(65 + letter_index) + str(number).zfill(2)
    # Extended range: 3574-46655 -> non-legacy base-36 string via table
    ext_idx = n - 3574
    return _b36_to_str(_EXT_COUNTER_TO_B36[ext_idx])


def _decode_base36(s: str) -> int:
    """Decode a sequence string back into an integer (ENC-FTR-056).

    Handles all formats in priority order:
    1. Legacy numeric (all digits): parse as decimal integer
    2. Legacy alphanumeric (letter + 2 digits, A01-Z99): decode as legacy
    3. Extended base-36 (non-legacy 3-char strings): decode via lookup table
    4. Longer strings: parse as plain integer (legacy overflow)
    """
    if not s:
        raise ValueError("Empty sequence")
    s = s.upper()
    # Legacy numeric (all digits, including 4+ digit overflow IDs)
    if s.isdigit():
        return int(s)
    # Legacy alphanumeric A01-Z99: single letter followed by exactly 2 digits
    if len(s) == 3 and s[0].isalpha() and s[1:].isdigit():
        letter_index = ord(s[0]) - 65
        number = int(s[1:])
        if 0 <= letter_index <= 25 and 1 <= number <= 99:
            return 1000 + (letter_index * 99) + (number - 1)
    # Extended base-36: look up in the reverse table
    try:
        b36_val = _str_to_b36(s)
    except ValueError:
        raise ValueError(f"Invalid sequence: {s!r}")
    counter = _EXT_B36_TO_COUNTER.get(b36_val)
    if counter is not None:
        return counter
    raise ValueError(f"Invalid sequence: {s!r}")


def _format_sequence(counter: int) -> str:
    """Encode an integer counter into a 3-char record ID sequence.

    Now uses base-36 encoding (ENC-FTR-056). Counter starts at 1.
    Legacy compatibility: counters 1-999 still produce '001'-'999'.
    """
    if counter < 1:
        raise ValueError(f"Counter must be >= 1, got {counter}")
    return _encode_base36(counter)


def _parse_sequence(seq: str) -> int:
    """Decode a record ID sequence back into an integer counter.

    Delegates to _decode_base36 which handles legacy numeric, A01-Z99, and base-36 formats.
    """
    return _decode_base36(seq)


# ---------------------------------------------------------------------------
# Counter management for record creation
# ---------------------------------------------------------------------------

def _max_existing_number(project_id: str, record_type: str) -> int:
    """Scan all records to find the highest numeric suffix (fallback for missing counter)."""
    ddb = _get_ddb()
    kwargs: Dict[str, Any] = {
        "TableName": DYNAMODB_TABLE,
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
            sk = item.get("record_id", {}).get("S", "")
            human_id = sk.split("#", 1)[1] if "#" in sk else sk
            parts = human_id.split("-")
            if len(parts) >= 3:
                try:
                    max_num = max(max_num, _decode_base36(parts[-1]))
                except ValueError:
                    pass
        last_key = query_resp.get("LastEvaluatedKey")
        if not last_key:
            break
        kwargs["ExclusiveStartKey"] = last_key
    return max_num


@_wa_timed("t_counter_ms")
def _next_record_id(project_id: str, prefix: str, record_type: str) -> str:
    """Allocate the next sequential record ID using an atomic counter."""
    ddb = _get_ddb()
    type_suffix = _TRACKER_TYPE_SUFFIX.get(record_type, "TSK")
    counter_key = {
        "project_id": _ser_s(project_id),
        "record_id": _ser_s(f"{_TRACKER_COUNTER_PREFIX}{record_type}"),
    }

    counter_item = ddb.get_item(
        TableName=DYNAMODB_TABLE, Key=counter_key, ConsistentRead=True,
    ).get("Item")

    seed_num = 0
    if not counter_item:
        seed_num = _max_existing_number(project_id, record_type)

    now = _now_z()
    update_resp = ddb.update_item(
        TableName=DYNAMODB_TABLE,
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
    next_num = int(attrs.get("next_num", {"N": str(seed_num + 1)}).get("N", str(seed_num + 1)))
    return f"{prefix}-{type_suffix}-{_encode_base36(next_num)}"


_SUBTASK_SUFFIX_CAPACITY = 260  # 10 digits * 26 letters = 260 sub-tasks per parent


def _next_subtask_suffix(project_id: str, parent_root_id: str) -> str:
    """Allocate the next sub-task suffix for a parent task (ENC-FTR-056).

    Uses a per-parent atomic counter: key {project_id, counter#subtask#{parent_root_id}}.
    Counter n -> suffix: digit = n // 26, letter = chr('A' + n % 26).
    Returns 2-char string like '0A', '0B', ..., '0Z', '1A', ..., '9Z'.
    Raises ValueError at n >= 260.
    """
    ddb = _get_ddb()
    counter_key = {
        "project_id": _ser_s(project_id),
        "record_id": _ser_s(f"{_TRACKER_COUNTER_PREFIX}subtask#{parent_root_id}"),
    }

    now = _now_z()
    update_resp = ddb.update_item(
        TableName=DYNAMODB_TABLE,
        Key=counter_key,
        UpdateExpression=(
            "SET next_num = if_not_exists(next_num, :seed) + :one, "
            "updated_at = :now, "
            "created_at = if_not_exists(created_at, :now), "
            "record_type = if_not_exists(record_type, :counter_type), "
            "item_id = if_not_exists(item_id, :counter_item_id)"
        ),
        ExpressionAttributeValues={
            ":seed": {"N": "0"},
            ":one": {"N": "1"},
            ":now": _ser_s(now),
            ":counter_type": _ser_s("counter"),
            ":counter_item_id": _ser_s(f"COUNTER-SUBTASK-{parent_root_id}"),
        },
        ReturnValues="UPDATED_NEW",
    )
    attrs = update_resp.get("Attributes", {})
    # next_num starts at 1 after first increment; subtract 1 for zero-based suffix
    n = int(attrs.get("next_num", {"N": "1"}).get("N", "1")) - 1

    if n >= _SUBTASK_SUFFIX_CAPACITY:
        raise ValueError(
            f"Sub-task capacity exhausted for parent {parent_root_id}. "
            f"Maximum is {_SUBTASK_SUFFIX_CAPACITY} sub-tasks per parent."
        )

    digit = n // 26
    letter = chr(ord("A") + n % 26)
    return f"{digit}{letter}"


# ---------------------------------------------------------------------------
# Response helpers
# ---------------------------------------------------------------------------

def _cors_headers() -> Dict[str, str]:
    return {
        "Access-Control-Allow-Origin": CORS_ORIGIN,
        "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Cookie, X-Coordination-Internal-Key",
        "Access-Control-Allow-Credentials": "true",
    }


def _response(status_code: int, body: Any) -> Dict:
    return {
        "statusCode": status_code,
        "headers": {**_cors_headers(), "Content-Type": "application/json"},
        "body": json.dumps(body, default=str),
    }


def _error(status_code: int, message: str, **extra) -> Dict:
    code = str(extra.pop("code", "") or "").strip().upper()
    if not code:
        if status_code == 400:
            code = "INVALID_INPUT"
        elif status_code == 401:
            code = "PERMISSION_DENIED"
        elif status_code == 403:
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
        elif status_code >= 500:
            code = "INTERNAL_ERROR"
        else:
            # ENC-TSK-R50 AC6 / ENC-ISS-864: a refusal is the caller's to fix, never INTERNAL_ERROR.
            code = "REQUEST_REJECTED"
    retryable = bool(extra.pop("retryable", status_code >= 500))
    details = dict(extra)
    body = {
        "success": False,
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


def _strictness_rank_table() -> List[Dict[str, Any]]:
    return [
        {"transition_type": name, "rank": _STRICTNESS_RANK[name]}
        for name in sorted(_VALID_TRANSITION_TYPES, key=lambda item: (_STRICTNESS_RANK[item], item))
    ]


def _tracker_create_validation_error(
    message: str,
    *,
    record_type: str,
    missing_required_fields: Optional[List[str]] = None,
    governed_rules: Optional[List[str]] = None,
    example_fix: Optional[Dict[str, Any]] = None,
) -> Dict:
    return _error(
        400,
        message,
        record_type=record_type,
        missing_required_fields=missing_required_fields or [],
        governed_rules=governed_rules or [],
        allowed_values={
            "priority": list(_VALID_PRIORITIES),
            "category": sorted(_VALID_CATEGORIES.get(record_type, set())),
        },
        example_fix=example_fix or {
            "tool": "tracker_create",
            "arguments": {
                "project_id": "<project_id>",
                "record_type": record_type,
                "title": "<title>",
                "governance_hash": "<governance_hash>",
            },
        },
    )


def _tracker_field_validation_error(
    message: str,
    *,
    field: str,
    record_id: str = "",
    record_type: str = "",
    expected_type: str = "",
    expected_format: str = "",
    allowed_values: Optional[List[str]] = None,
    governed_rules: Optional[List[str]] = None,
    example_fix: Optional[Dict[str, Any]] = None,
) -> Dict:
    details: Dict[str, Any] = {
        "field": field,
        "record_id": record_id or None,
        "record_type": record_type or None,
        "expected_type": expected_type or None,
        "expected_format": expected_format or None,
        "allowed_values": allowed_values or None,
        "governed_rules": governed_rules or [],
        "example_fix": example_fix or {
            "tool": "tracker_set",
            "arguments": {
                "record_id": record_id or "<record_id>",
                "field": field,
                "value": "<valid-value>",
                "governance_hash": "<governance_hash>",
            },
        },
    }
    if field == "transition_type":
        details["strictness_rank"] = _strictness_rank_table()
    clean_details = {
        key: value
        for key, value in details.items()
        if value not in (None, "", [], {})
    }
    return _error(400, message, **clean_details)


# ---------------------------------------------------------------------------
# EventBridge (reopen events)
# ---------------------------------------------------------------------------

def _emit_reopen_event(project_id, record_type, record_id, previous_status, new_status, reopened_at):
    detail = {
        "project_id": project_id, "record_type": record_type,
        "record_id": record_id, "previous_status": previous_status,
        "new_status": new_status, "reopened_at": reopened_at,
    }
    try:
        _get_events().put_events(Entries=[{
            "Source": EVENT_SOURCE, "DetailType": EVENT_DETAIL_TYPE_REOPENED,
            "Detail": json.dumps(detail), "EventBusName": EVENT_BUS,
        }])
    except Exception as exc:
        logger.error("EventBridge put_events failed: %s", exc)


# ---------------------------------------------------------------------------
# ENC-FTR-111 / ENC-TSK-H83 — Universal Arc-Walker circuit breaker (auto_walk_opt_out)
# ---------------------------------------------------------------------------
def _coerce_bool(val: Any) -> bool:
    """Coerce a JSON/string/numeric/bool input to a real Python bool (for DynamoDB BOOL storage).
    MCP/JSON callers may send the string 'false', which is truthy if stored verbatim."""
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    return str(val).strip().lower() in ("true", "1", "yes", "on")


def _is_human_request(claims: Optional[Dict]) -> bool:
    """A human (Cognito) request, as opposed to an internal-key / agent request. ENC-TSK-H83:
    the auto_walk_opt_out latch fires only on human-initiated non-forward transitions."""
    return bool(claims) and claims.get("auth_mode") != "internal-key"


def _is_person(claims: Optional[Dict]) -> bool:
    """A signed-in person, and not the agents' own user (ENC-TSK-U28-0P, ENC-ISS-A52 (d)).

    An agent can ask coordination_api for a session of the user made for agents. Its ID token is as real as a
    person's, so what only a person may do to a task asks for this. The rule is that of coordination_api
    _is_human_cognito_principal; signature, expiry and audience are checked by _verify_token. Fail-closed."""
    if not claims or str(claims.get("token_use") or "").strip().lower() != "id":
        return False
    name, _, domain = str(claims.get("email") or "").strip().lower().rpartition("@")
    machine = os.environ.get("ESCALATION_MACHINE_EMAIL_DOMAINS", "enceladus.internal").lower().split(",")
    return bool(name) and domain not in {d.strip() for d in machine}


def _human_actor(claims: Optional[Dict]) -> str:
    """Best-effort human identity for audit attribution."""
    if not claims:
        return "unknown_user"
    return claims.get("cognito:username") or claims.get("sub") or "unknown_user"


def _is_task_non_forward(current_status: str, target_status: str) -> Tuple[bool, str]:
    """ENC-TSK-H83: classify a task status change as non-forward. Returns (is_non_forward, reason).
    A regression is a backward move by ordinal rank; 'coding-updates' is the deploy-success
    re-entry case (it has no forward rank). Same-status and forward moves return (False, '')."""
    cur = (current_status or "").strip().lower()
    tgt = (target_status or "").strip().lower()
    if not tgt or tgt == cur:
        return False, ""
    if tgt == "coding-updates":
        return True, "coding-updates re-entry"
    cur_rank = _TASK_STATUS_RANK.get(cur)
    tgt_rank = _TASK_STATUS_RANK.get(tgt)
    if cur_rank is not None and tgt_rank is not None and tgt_rank < cur_rank:
        return True, "regression"
    return False, ""


def _opt_out_latch_history_entry(now: str, latched_by: str, from_status: str,
                                 to_status: str, reason: str) -> Dict:
    """Build the Artifact-Genesis history entry recorded on an auto_walk_opt_out latch (AC-2/AC-4).
    No silent mutations: every latch is accompanied by this governed audit entry."""
    msg = (
        f"[ARC-WALKER][OPT-OUT-LATCH] auto_walk_opt_out latched true: human {latched_by} "
        f"non-forward transition {from_status or '?'} -> {to_status} ({reason}). The Universal "
        f"Arc-Walker (ENC-FTR-111) will not auto-advance this record until the latch is cleared."
    )
    return {"M": {
        "timestamp": _ser_s(now), "status": _ser_s("worklog"),
        "description": _ser_s(msg),
    }}


def _emit_opt_out_latch_event(project_id: str, record_type: str, record_id: str,
                              from_status: str, to_status: str, reason: str,
                              latched_by: str) -> None:
    """Emit the Artifact-Genesis telemetry event for an auto_walk_opt_out latch (best-effort)."""
    detail = {
        "project_id": project_id, "record_type": record_type, "record_id": record_id,
        "event": "auto_walk_opt_out_latched", "advanced_by": ARC_WALKER_ACTOR,
        "latched_by": latched_by, "trigger": reason,
        "from_status": from_status, "to_status": to_status, "latched_at": _now_z(),
    }
    try:
        _get_events().put_events(Entries=[{
            "Source": EVENT_SOURCE, "DetailType": EVENT_DETAIL_TYPE_OPT_OUT_LATCHED,
            "Detail": json.dumps(detail), "EventBusName": EVENT_BUS,
        }])
    except Exception as exc:
        logger.error("opt_out latch event emit failed: %s", exc)


def _opt_out_state_history_entry(now: str, latched: bool, actor: str) -> Dict:
    """ENC-TSK-H86 (T5): Artifact-Genesis history entry for an EXPLICIT (human/agent) set or clear
    of auto_walk_opt_out via tracker.set. Carries an [ARC-WALKER][OPT-OUT-SET|OPT-OUT-CLEAR] marker
    so the read-only convergence/telemetry probe (arc_walk_metrics) can count latch/clear events
    from record history. The auto-latch path (H83) records its own [OPT-OUT-LATCH] entry."""
    marker = "OPT-OUT-SET" if latched else "OPT-OUT-CLEAR"
    verb = "latched true" if latched else "cleared (set false)"
    msg = (
        f"[ARC-WALKER][{marker}] auto_walk_opt_out {verb} by {actor or 'unknown'}. "
        f"The Universal Arc-Walker (ENC-FTR-111) "
        + ("will not auto-advance this record while the latch is set."
           if latched else "may auto-advance this record across mechanical gates again.")
    )
    return {"M": {
        "timestamp": _ser_s(now), "status": _ser_s("worklog"), "description": _ser_s(msg),
    }}


def _emit_opt_out_state_event(project_id: str, record_type: str, record_id: str,
                              latched: bool, actor: str) -> None:
    """ENC-TSK-H86 (T5) / ENC-FTR-111 AC-6: emit the opt_out latch-or-clear telemetry event for an
    EXPLICIT tracker.set of auto_walk_opt_out (the H83 auto-latch path emits its own latch event).
    Both latch and clear feed the ENC-TSK-B66 observability dashboard. Best-effort — a telemetry
    failure never rolls back the already-committed field write."""
    detail = {
        "project_id": project_id, "record_type": record_type, "record_id": record_id,
        "event": "auto_walk_opt_out_latched" if latched else "auto_walk_opt_out_cleared",
        "advanced_by": ARC_WALKER_ACTOR, "actor": actor or "unknown",
        "latched": bool(latched), "trigger": "explicit_set" if latched else "explicit_clear",
        "changed_at": _now_z(),
    }
    detail_type = EVENT_DETAIL_TYPE_OPT_OUT_LATCHED if latched else EVENT_DETAIL_TYPE_OPT_OUT_CLEARED
    try:
        _get_events().put_events(Entries=[{
            "Source": EVENT_SOURCE, "DetailType": detail_type,
            "Detail": json.dumps(detail), "EventBusName": EVENT_BUS,
        }])
    except Exception as exc:  # noqa: BLE001
        logger.error("opt_out state event emit failed: %s", exc)


def _emit_auto_merge_event(project_id: str, record_type: str, superseded_id: str,
                           canonical_id: str, cluster_id: Optional[str], cosine: Any,
                           calibrated_prob: Any, precision_lcb: Any) -> None:
    """ENC-TSK-I09: stream one MECHANICAL auto-merge to the io-reviewable audit feed
    (DOC-DF651F07D5C2 §8). Best-effort — a telemetry failure never rolls back the
    (already-committed, reversible) supersession."""
    detail = {
        "project_id": project_id, "record_type": record_type,
        "event": "dedup_auto_merged", "advanced_by": ARC_WALKER_ACTOR,
        "superseded_id": superseded_id, "canonical_id": canonical_id,
        "cluster_id": cluster_id, "cosine": cosine,
        "calibrated_prob": calibrated_prob, "precision_lcb": precision_lcb,
        "reversible": True, "merged_at": _now_z(),
    }
    try:
        _get_events().put_events(Entries=[{
            "Source": EVENT_SOURCE, "DetailType": EVENT_DETAIL_TYPE_AUTO_MERGED,
            "Detail": json.dumps(detail), "EventBusName": EVENT_BUS,
        }])
    except Exception as exc:
        logger.error("auto-merge audit event emit failed: %s", exc)


# ---------------------------------------------------------------------------
# ENC-TSK-H85 / ENC-FTR-111 Phase 1 — Universal Arc-Walker: synchronous inline mechanical walk.
#
# After any successful FORWARD task advance, the walker loops forward across the Phase-1 MECHANICAL
# gates in the SAME Lambda invocation before returning (DOC-078C57FC1BE6 §6.1). Phase 1 covers
# exactly two legs (§3.1 / §11):
#   - <deploy-arc>|merged-main -> deploy-init  (auto-walkable only on ci_triggered projects; O-2)
#   - code_only|merged-main    -> closed       (reuses the stored commit_sha + a GitHub compare)
#
# Eligibility is decided SOLELY by the Lifecycle Service evaluate_auto_walk verdict (gate_class
# MECHANICAL + the deploy_policy O-2 qualifier) — NEVER from evidence-field emptiness (§7.2, the
# "coding-complete trap"). The walk honors the auto_walk_opt_out latch (§7.4), pins the matrix
# version (§8), integrity-checks checkout_transition_type (B07/B08 → 409 halt), performs each step
# as an idempotent conditional write (advance iff status == expected_prior), halts at the first
# attestation / opt-out / gate-fail boundary, and emits an Artifact-Genesis record per crossing.
# The walker writes under write_source=system:arc-walker and can NEVER clear the opt-out latch.
# ---------------------------------------------------------------------------
_ARC_WALK_MAX_STEPS = 8  # safety depth cap (§9 cascade-runaway mitigation); Phase 1 needs <= 1.
_ARC_WALK_DEPLOY_ARC_TYPES = frozenset({"github_pr_deploy", "lambda_deploy", "web_deploy"})


def _arc_walk_next_candidate(transition_type: str, current_status: str) -> Optional[str]:
    """Propose the single forward status the Phase-1 arc-walker would attempt from current_status,
    or None when there is no Phase-1 MECHANICAL leg out of current_status. This only PROPOSES a
    target; the authoritative mechanical/deploy_policy eligibility ruling is the Lifecycle Service
    evaluate_auto_walk verdict (DOC-078C57FC1BE6 §3.1/§11)."""
    tt = (transition_type or "github_pr_deploy").strip().lower()
    cur = (current_status or "").strip().lower()
    if cur == "merged-main":
        if tt == "code_only":
            return "closed"
        if tt in _ARC_WALK_DEPLOY_ARC_TYPES:
            return "deploy-init"
    return None


def _arc_walk_compare_commit_to_main(owner: str, repo: str, sha: str) -> Tuple[bool, str]:
    """code_only|closed is MECHANICAL because the system already holds the commit_sha (the agent
    supplied it at `committed`); the gate's only action is a system-run GitHub compare confirming the
    commit is an ancestor of main (DOC-078C57FC1BE6 §3.1). Routed through github_integration (the
    GitHub external-fact surface); tracker_mutation never calls GitHub directly."""
    if not GITHUB_INTEGRATION_API_BASE:
        logger.warning("[H85] GITHUB_INTEGRATION_API_BASE not set; cannot compare %s to main", sha)
        return False, "github_integration_unconfigured"
    url = (
        f"{GITHUB_INTEGRATION_API_BASE}/commits/compare-main"
        f"?owner={urllib.parse.quote(owner)}"
        f"&repo={urllib.parse.quote(repo)}"
        f"&sha={urllib.parse.quote(sha)}"
    )
    req = urllib.request.Request(url, method="GET", headers={
        "X-Coordination-Internal-Key": COORDINATION_INTERNAL_API_KEY,
    })
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read())
            if data.get("valid"):
                return True, str(data.get("status", "ancestor"))
            return False, str(data.get("reason", "not_ancestor_of_main"))
    except Exception as exc:  # noqa: BLE001
        logger.error("[H85] commit compare-main call failed: %s", exc)
        return False, f"compare_service_error: {exc}"


def _arc_walk_history_entry(now: str, from_status: str, to_status: str, gate_class: Optional[str],
                            derivation: str, matrix_version: Any) -> Dict:
    """Artifact-Genesis history entry for one auto-walk crossing (DOC-078C57FC1BE6 §8 — no silent
    mutations). Carries advanced_by, the gate crossed + its class, the derivation, the matrix ref,
    and the trigger (sync)."""
    msg = (
        f"[ARC-WALKER][AUTO-ADVANCE] {from_status or '?'} -> {to_status} "
        f"(gate_class={gate_class}, trigger=sync, matrix_version={matrix_version}). "
        f"{derivation} advanced_by={ARC_WALKER_ACTOR}."
    )
    return {"M": {
        "timestamp": _ser_s(now), "status": _ser_s("worklog"), "description": _ser_s(msg),
    }}


def _emit_arc_walk_event(project_id: str, record_id: str, from_status: str, to_status: str,
                         gate_class: Optional[str], derivation: str, matrix_version: Any,
                         latency_ms: int) -> None:
    """Emit the ARC_WALK Artifact-Genesis telemetry event (DOC-078C57FC1BE6 §10). Best-effort — a
    telemetry failure never rolls back the (already-committed) conditional advance."""
    detail = {
        "project_id": project_id, "record_type": "task", "record_id": record_id,
        "event": "arc_walk_advanced", "advanced_by": ARC_WALKER_ACTOR,
        "from_status": from_status, "to_status": to_status, "gate_class": gate_class,
        "derivation": derivation, "trigger": "sync", "matrix_version": matrix_version,
        "latency_ms": latency_ms, "advanced_at": _now_z(),
    }
    try:
        _get_events().put_events(Entries=[{
            "Source": EVENT_SOURCE, "DetailType": EVENT_DETAIL_TYPE_ARC_WALK,
            "Detail": json.dumps(detail), "EventBusName": EVENT_BUS,
        }])
    except Exception as exc:  # noqa: BLE001
        logger.error("arc_walk event emit failed: %s", exc)


def _arc_walk_after_advance(project_id: str, record_id: str, item_data: Dict,
                            landed_status: str) -> Dict:
    """ENC-TSK-H85 / ENC-FTR-111 Phase 1 (T4) — drive the synchronous inline mechanical walk.

    Called after a successful forward task advance committed to `landed_status`. Loops forward across
    the Phase-1 mechanical gates, halting at the first attestation / opt-out / gate-fail boundary.
    Returns a structured summary (never raises into the caller's response). NEVER fails the agent's
    original advance — the walk is a pure optimization on top of an already-committed transition."""
    transition_type = (item_data.get("transition_type") or "github_pr_deploy").strip().lower()
    checkout_tt = (item_data.get("checkout_transition_type") or "").strip().lower()
    opt_out = _coerce_bool(item_data.get("auto_walk_opt_out", False))
    commit_sha = (item_data.get("commit_sha") or "").strip().lower()
    subtask_ids = item_data.get("subtask_ids") or []

    pinned_raw = item_data.get("checkout_matrix_version")
    try:
        pinned_matrix = int(pinned_raw) if pinned_raw not in (None, "") else MATRIX_VERSION
    except (TypeError, ValueError):
        pinned_matrix = MATRIX_VERSION

    summary: Dict[str, Any] = {"walked": [], "trigger": "sync", "matrix_version": pinned_matrix}

    # §7.4 opt-out circuit breaker: a latched record is demoted to ATTESTATION. The walker halts
    # before ANY evaluation or write and can never clear the latch (ENC-TSK-H83).
    if opt_out:
        summary["halted_reason"] = "opt_out_latched"
        return summary

    # §8 transition_type integrity (B07/B08): a mismatch between the type stamped at checkout and the
    # live type is a governance-integrity violation — halt with 409 exactly as an agent advance would.
    if checkout_tt and checkout_tt != transition_type:
        summary["halted_reason"] = "transition_type_integrity_409"
        summary["halt_status"] = 409
        summary["checkout_transition_type"] = checkout_tt
        summary["current_transition_type"] = transition_type
        return summary

    ddb = _get_ddb()
    key = _build_key(project_id, "task", record_id)
    current = (landed_status or "").strip().lower()

    for _ in range(_ARC_WALK_MAX_STEPS):
        target = _arc_walk_next_candidate(transition_type, current)
        if target is None:
            # No outgoing mechanical leg — the next gate is attestation / external-fact / terminal.
            summary["halted_reason"] = "no_mechanical_gate"
            break

        step_start = dt.datetime.utcnow()

        # (1) Eligibility — authoritative MECHANICAL + deploy_policy (O-2) verdict from the service.
        verdict = _invoke_lifecycle_action({
            "action": "evaluate_auto_walk",
            "transition_type": transition_type,
            "target_status": target,
            "project_id": project_id,
        })
        if verdict is None:
            summary["halted_reason"] = "lifecycle_service_unavailable"
            break
        gate_class = verdict.get("gate_class")
        # §8 matrix pinning: never auto-cross under a matrix version other than the pinned one.
        v_matrix = verdict.get("matrix_version")
        if v_matrix is not None and int(v_matrix) != int(pinned_matrix):
            summary["halted_reason"] = "matrix_version_mismatch"
            summary["service_matrix_version"] = v_matrix
            break
        if not verdict.get("auto_walkable"):
            # First attestation / external-fact / manual-deploy boundary — halt (§7).
            summary["halted_reason"] = verdict.get("reason") or f"gate_not_auto_walkable:{gate_class}"
            summary["gate_class"] = gate_class
            break

        # (2) Legality — reuse the full Lifecycle Service gate set (transition validity + subtask gate
        # + evidence shape). code_only|closed evidence is the stored commit_sha the agent already gave.
        evidence: Dict[str, Any] = {}
        if target == "closed" and transition_type == "code_only":
            evidence = {"code_on_main_evidence": {"commit_sha": commit_sha}}
        legal = _invoke_lifecycle_action({
            "action": "validate_transition",
            "project_id": project_id, "record_id": record_id, "record_type": "task",
            "current_status": current, "target_status": target,
            "transition_type": transition_type, "transition_evidence": evidence,
            "subtask_ids": subtask_ids, "is_checkout_service_request": True,
        })
        if legal is None:
            summary["halted_reason"] = "lifecycle_service_unavailable"
            break
        if not legal.get("allow"):
            err = legal.get("error") or {}
            summary["halted_reason"] = f"gate_fail:{err.get('code', 'INVALID')}"
            break

        # (3) Per-leg derivation + extra evidence persistence.
        extra_set = ""
        extra_vals: Dict[str, Any] = {}
        add_clause = ""
        _aw_closed_at_pending = False
        if target == "closed" and transition_type == "code_only":
            if not re.match(r"^[0-9a-f]{40}$", commit_sha):
                summary["halted_reason"] = "gate_fail:missing_commit_sha"
                break
            owner, repo = _resolve_github_repo(project_id)
            if not owner or not repo:
                summary["halted_reason"] = "gate_fail:repo_unresolved"
                break
            ok, why = _arc_walk_compare_commit_to_main(owner, repo, commit_sha)
            if not ok:
                summary["halted_reason"] = f"gate_fail:compare:{why}"
                break
            derivation = (
                f"code_only|closed reuses commit_sha {commit_sha[:12]} (supplied at committed) and a "
                f"system-run GitHub compare confirmed it is an ancestor of main ({why})."
            )
            extra_set = ", code_on_main_evidence = :coe"
            extra_vals[":coe"] = {"M": {
                "commit_sha": _ser_s(commit_sha), "github_verified": {"BOOL": True},
            }}
            # ENC-TSK-S96-0A (W1.1): the walker's code_only close is a close, so it
            # stamps closed_at. It rides extra_set, which is spliced inside SET and
            # before add_clause (ENC-TSK-P49). now2 is minted just below and is the
            # same instant the status transition records.
            _aw_closed_at_pending = True
            add_clause = " ADD closed_count :one"
        else:
            derivation = (
                "deploy-init records an initiation timestamp; on a ci_triggered project the merge "
                "entails initiation (ruling O-2) — no new external-world claim is introduced."
            )

        # (4) Idempotent conditional write: advance iff status == expected_prior (§8 idempotency).
        now2 = _now_z()
        if _aw_closed_at_pending:
            _aw_cl_expr, _aw_cl_vals = _closed_at_set_parts(now2)
            extra_set += _aw_cl_expr
            extra_vals.update(_aw_cl_vals)
        hentry = _arc_walk_history_entry(now2, current, target, gate_class, derivation, pinned_matrix)
        note = f"[ARC-WALKER] auto-advanced {current} -> {target} (system:arc-walker)"
        ws_av = {"M": {
            "channel": _ser_s(ARC_WALKER_ACTOR), "provider": _ser_s(ARC_WALKER_ACTOR),
            "dispatch_id": _ser_s(""), "coordination_request_id": _ser_s(""),
            "timestamp": _ser_s(now2),
        }}
        # ENC-TSK-S94 (ENC-ISS-908): the walker's advances -- the code_only close
        # among them -- allocated no version_seq, so they never reached the feed
        # delta. The fragment must sit INSIDE SET and BEFORE add_clause (ENC-TSK-P49:
        # a SET assignment after " ADD ..." is a ValidationException), and it stamps
        # write_kind in place of the local ":wk" assignment removed here.
        _aw_vseq_expr, _aw_vseq_vals = _sequencing_parts_or_governed()
        update_expr = (
            "SET #s = :next, updated_at = :now, last_update_note = :note, write_source = :wsrc, "
            "sync_version = if_not_exists(sync_version, :zero) + :one, "
            "history = list_append(if_not_exists(history, :empty), :hentry)"
            + extra_set + _aw_vseq_expr + add_clause
        )
        attr_vals = {
            ":next": _ser_s(target), ":now": _ser_s(now2), ":note": _ser_s(note), ":wsrc": ws_av,
            ":zero": {"N": "0"}, ":one": {"N": "1"},
            ":hentry": {"L": [hentry]}, ":empty": {"L": []},
            ":expected": _ser_s(current),
        }
        attr_vals.update(extra_vals)
        attr_vals.update(_aw_vseq_vals)
        try:
            ddb.update_item(
                TableName=DYNAMODB_TABLE, Key=key,
                UpdateExpression=update_expr,
                ConditionExpression="#s = :expected",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues=attr_vals,
            )
        except ClientError as exc:
            if _is_conditional_check_failed(exc):
                # A concurrent advance moved the record off expected_prior. The conditional write is
                # the idempotency guard (§8/§9): no double-step, no lost update — halt cleanly.
                summary["halted_reason"] = "concurrent_advance"
                break
            logger.error("[H85] arc-walk conditional write failed: %s", exc)
            summary["halted_reason"] = "write_error"
            break
        except Exception as exc:  # noqa: BLE001
            logger.error("[H85] arc-walk write error: %s", exc)
            summary["halted_reason"] = "write_error"
            break

        latency_ms = int((dt.datetime.utcnow() - step_start).total_seconds() * 1000)
        _emit_arc_walk_event(project_id, record_id, current, target, gate_class,
                             derivation, pinned_matrix, latency_ms)
        summary["walked"].append({
            "from": current, "to": target, "gate_class": gate_class,
            "derivation": derivation, "matrix_version": pinned_matrix, "latency_ms": latency_ms,
        })
        current = target
    else:
        # Loop exhausted the depth cap without an explicit halt (should be unreachable in Phase 1).
        summary.setdefault("halted_reason", "max_steps_reached")

    summary["final_status"] = current
    return summary


# ---------------------------------------------------------------------------
# Route handlers
# ---------------------------------------------------------------------------

def _handle_get_record(project_id: str, record_type: str, record_id: str) -> Dict:
    """GET /{project}/{type}/{id} — return full deserialized record."""
    try:
        item = _get_record_full_with_gamma_fallback(project_id, record_type, record_id)
    except Exception as exc:
        logger.error("get_item failed: %s", exc)
        return _error(500, "Database read failed.")

    if item is None:
        return _error(404, f"Record not found: {record_id}")

    id_key = f"{record_type}_id"
    # _deser_item exposes item_id; feed_query maps that to {type}_id. Align GET
    # responses so record_extensions can resolve the canonical id (ENC-TSK-K26).
    canonical_id = str(item.get(id_key) or item.get("item_id") or record_id or "")
    if canonical_id and not item.get(id_key):
        item[id_key] = canonical_id
    try:
        from record_extensions import (
            attach_record_extensions,
            query_typed_relationships_for_projects,
        )

        def _ddb_str(raw: Dict, key: str) -> str:
            val = raw.get(key, {})
            return val.get("S", "") if isinstance(val, dict) else ""

        def _ddb_float(raw: Dict, key: str) -> float:
            val = raw.get(key, {})
            try:
                return float(val.get("N", "0"))
            except (TypeError, ValueError):
                return 0.0

        edges_by_source = query_typed_relationships_for_projects(
            _get_ddb(),
            DYNAMODB_TABLE,
            [project_id],
            ddb_str=_ddb_str,
            ddb_float=_ddb_float,
        )
        attach_record_extensions([item], id_key, record_type, edges_by_source)
    except Exception as exc:
        logger.warning("Failed to attach record extensions for %s: %s", record_id, exc)

    return _response(200, {"success": True, "record": item})


def _add_checkout_state_ne_filter(checkout_state_ne: str, filter_parts: List[str],
                                   expr_names: Dict[str, str], expr_values: Dict[str, Any]) -> None:
    """ENC-TSK-Q14 (M36 tile/Feed invariant): `checkout_state_ne` query-param
    support, shared verbatim by _handle_list_records's two branches (plain
    list) and _census_walk's two branches (census primary walk) so a census
    page cursor replayed into the list route excludes exactly the same rows
    the census walk already excluded.

    Appends `(attribute_not_exists(#cs) OR #cs <> :csne)` to `filter_parts`
    -- a row with NO checkout_state attribute at all (the common case: most
    records are never checked out) passes, and a row whose checkout_state
    equals the given value is excluded; any other checkout_state value
    passes. Mutates `filter_parts`/`expr_names`/`expr_values` in place;
    no-op when `checkout_state_ne` is falsy/blank.

    Deliberately does NOT touch ProjectionExpression -- DynamoDB evaluates
    FilterExpression against the full stored item before projection is
    applied, so a filtered-on attribute need not be projected for the
    caller to receive back (real DynamoDB behavior; fake_ddb_paging.py's
    PagingTable mirrors it).
    """
    checkout_state_ne = str(checkout_state_ne or "").strip()
    if not checkout_state_ne:
        return
    filter_parts.append("(attribute_not_exists(#cs) OR #cs <> :csne)")
    expr_names["#cs"] = "checkout_state"
    expr_values[":csne"] = _ser_s(checkout_state_ne)


# ---------------------------------------------------------------------------
# ENC-TSK-R35 (ENC-PLN-100 C3.2 / BRD FR-24 / ruling A11): compact default
# projection for the list route.
#
# Behind TRACKER_LIST_COMPACT ("false" == today's behavior; "true" on gamma
# via 02-compute.yaml). When ON and the caller passes no `fields=`, each list
# row carries only the _LIST_COMPACT_FIELDS summary attributes -- description,
# every *evidence* field, history/worklog, technical_notes etc. are NOT read
# into the response. A11 (no silent data loss to any consumer) is honored by:
#   * `fields=a,b,c` -> EXACTLY those fields (key attrs needed for the cursor
#     are fetched but stripped from the row); `fields=full` -> whole item.
#     An explicit `fields=` is honored regardless of the flag (new opt-in
#     param; no pre-existing caller sends it).
#   * a projected response is always labelled (`projection`: "compact" |
#     "fields"); a full response carries no marker (flag-off bytes unchanged).
#   * every in-repo caller that reads an excluded field passes `fields=`
#     (contract test: test_list_compact_projection_r35.py).
# RRU NOTE: DynamoDB bills Query RRU on the size of the item *as stored in the
# table/index*, before ProjectionExpression. project-type-index is
# ProjectionType ALL (01-data.yaml) and the base-table branch reads whole
# items, so ProjectionExpression cuts Lambda<->DDB transfer, deserialization
# and the response/API-Gateway payload (the 6MB 413 risk) but NOT RRU. Cutting
# RRU needs a new KEYS_ONLY/INCLUDE GSI (CFN: one GSI per update, projection
# immutable) -- out of scope here, reported on the task.
# ---------------------------------------------------------------------------
_LIST_DEFAULT_PAGE_SIZE = 50
_LIST_MAX_PAGE_SIZE = 200
_LIST_KEY_FIELDS = ("project_id", "record_id", "record_type")  # cursor + counter filter
_LIST_FIELDS_MAX = 64
_LIST_FIELD_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_LIST_COMPACT_FIELDS = (
    # identity / keys
    "project_id", "record_id", "item_id", "id", "record_type", "subtype",
    # summary
    "title", "status", "priority", "severity", "category", "provenance",
    "created_at", "updated_at", "created_by", "assigned_to", "owners",
    "last_update_note", "update", "components", "transition_type",
    # lineage / relationships (ids only)
    "parent", "parent_task_id", "is_child", "subtask_ids", "primary_task",
    # ENC-TSK-S96-0F (ENC-PLN-108 W1.6): the authored plan-wave label -- a short, usually
    # absent string. Listed so a wave a plan author just wrote is visible when listing tasks.
    "wave",
    "related_task_ids", "related_issue_ids", "related_feature_ids",
    # checkout / liveness
    "checkout_state", "checked_out_by", "checked_out_at",
    "active_agent_session", "active_agent_session_id",
    # versioning
    "sync_version", "version_seq",
    # scoring summaries
    "resonance_score", "confidence", "compliance_score",
)


def _list_compact_enabled() -> bool:
    """Read at request time so the flag toggles (and rolls back) without a redeploy."""
    return os.environ.get("TRACKER_LIST_COMPACT", "false").strip().lower() == "true"


def _is_list_count_request(query_params: Dict, compact_on: bool) -> bool:
    """Count-style requests route to the bounded census (mode=census) walk.

    `count=true` is a new opt-in param (always honored). `limit=0` /
    `page_size=0` previously clamped to a 1-row page, so routing them to the
    census is a behavior change and is gated on the flag.
    """
    if str(query_params.get("count") or "").strip().lower() in ("true", "1", "yes"):
        return True
    if compact_on:
        for key in ("limit", "page_size"):
            if str(query_params.get(key) if query_params.get(key) is not None else "").strip() == "0":
                return True
    return False


def _resolve_list_projection(query_params: Dict, compact_on: bool):
    """Return (mode, fetch_attrs, response_fields, error_response).

    mode: "full" (no projection), "compact", or "fields". `fetch_attrs` is the
    ProjectionExpression attribute list (None for full); `response_fields` is
    the exact key set rows are trimmed to (only for mode "fields").
    """
    raw = str(query_params.get("fields") or "").strip()
    if raw:
        if raw.lower() == "full":
            return "full", None, None, None
        requested: List[str] = []
        for name in (p.strip() for p in raw.split(",")):
            if not name:
                continue
            if not _LIST_FIELD_NAME_RE.match(name):
                return None, None, None, _error(400, f"Invalid fields entry '{name}'.")
            if name not in requested:
                requested.append(name)
        if not requested:
            return None, None, None, _error(400, "fields must name at least one attribute (or 'full').")
        if len(requested) > _LIST_FIELDS_MAX:
            return None, None, None, _error(400, f"fields accepts at most {_LIST_FIELDS_MAX} attributes.")
        fetch = list(requested) + [k for k in _LIST_KEY_FIELDS if k not in requested]
        return "fields", fetch, requested, None
    if compact_on:
        return "compact", list(_LIST_COMPACT_FIELDS), None, None
    return "full", None, None, None


def _apply_list_projection(kwargs: Dict[str, Any], attrs: List[str]) -> None:
    """Attach a ProjectionExpression (every attr aliased -> no reserved-word risk)."""
    names = dict(kwargs.get("ExpressionAttributeNames") or {})
    aliases = []
    for idx, attr in enumerate(attrs):
        alias = f"#pj{idx}"
        names[alias] = attr
        aliases.append(alias)
    kwargs["ProjectionExpression"] = ", ".join(aliases)
    kwargs["ExpressionAttributeNames"] = names


_LIST_RECORDS_MAX_RAW_PAGES = 10  # ENC-TSK-Q13: bounded per-invocation raw-page
# budget (was the old max_pages=10 loop bound) -- caps DynamoDB cost when a
# FilterExpression rejects most of a raw page. Unlike the pre-Q13 code, hitting
# this budget with rows still possible ALWAYS yields a next_cursor (+
# page_truncated: true) instead of silently truncating with no way back in.


# ENC-TSK-Q14 (O2.1) -- census mode (`mode=census`) budgets, D3. Bounded
# synchronous walk: no async materialized census in v1. Either bound trips
# -> count_truncated: true, exhausted: false. Env-overridable so a prod
# incident can widen/narrow the budget without a redeploy.
CENSUS_MAX_RAW_PAGES = int(os.environ.get("CENSUS_MAX_RAW_PAGES", "50"))
CENSUS_WALL_CLOCK_MS = int(os.environ.get("CENSUS_WALL_CLOCK_MS", "6000"))
_CENSUS_RAW_PAGE_LIMIT = 200  # D3: raw Query() Limit per page (max page_size).
_CENSUS_IDS_INLINE_CAP = 500  # decisions.md: fixed constant, echoed in payload
# (not adaptive) as `ids_inline_cap`. `ids` is included in the census
# payload iff count <= this cap.


def _census_walk(project_id: str, record_type: str = "", status_filter: str = "",
                  max_raw_pages: Optional[int] = None, wall_clock_ms: Optional[int] = None,
                  clock=None, checkout_state_ne: str = "") -> Dict[str, Any]:
    """ENC-TSK-Q14 (O2.1): bounded raw walk over every matching record.

    Reuses the O1 (_handle_list_records) branch selection (base table vs
    project-type-index GSI, D6) and loop shape, but always walks to
    exhaustion or a budget (D3) instead of stopping at one handler page --
    this is the count/anchor source for census mode, not a paginated list.

    `ProjectionExpression` trims each item to project_id, record_id,
    record_type, status, title, updated_at, item_id (O2.1) -- census never
    needs the full record. project_id/record_id/record_type are kept even
    though they're constant/filtered-on because _encode_list_cursor (O1.1)
    needs them to mint page-anchor cursors (O2.2) straight from these rows
    -- `record_id` here is always the RAW DynamoDB sort key
    (`<record_type>#<item_id>`), never the caller-facing item id, and
    _encode_list_cursor/_decode_list_cursor keep using it unchanged
    (ENC-TSK-Q27). `item_id` is projected so `_census_item_id` (O2.4a,
    ENC-TSK-Q27) can prefer the row's own attribute over deriving it by
    string-splitting `record_id` -- see that helper's docstring. `rows`
    itself is never id-normalized; only the caller-facing payload built
    from it is (`_census_pages` anchors, `_handle_list_census`'s `ids`).
    `checkout_state` is deliberately NOT added here even when
    `checkout_state_ne` is set -- FilterExpression is evaluated against the
    full stored item before ProjectionExpression trims it for return, so
    filtering on checkout_state needs no projection (_add_checkout_state_ne_filter).
    Counter rows (record_id starting with `_TRACKER_COUNTER_PREFIX`, the
    same sentinel `_query_all_project_tasks` guards against) are dropped
    from `rows` as they stream in, same as `_handle_list_records` drops
    record_type == "counter" (ENC-TSK-Q13) -- counters are bookkeeping
    rows, never census subjects.

    `checkout_state_ne` (ENC-TSK-Q14, M36 tile/Feed invariant): applied
    IDENTICALLY to _handle_list_records's own `checkout_state_ne` handling
    (_add_checkout_state_ne_filter, shared) -- rows whose checkout_state
    equals this value are excluded INSIDE the walk via FilterExpression,
    not post-filtered in Python, so a census page cursor (O2.2) replayed
    into _handle_list_records with the same checkout_state_ne resumes at
    exactly the next slice this walk would have produced. The escalation
    second walk (_census_escalation_walk) does NOT take this parameter --
    escalation rows have no checkout_state attribute at all, so they can
    never match a checkout_state exclusion and are always unaffected.

    Returns {rows, exhausted, truncated_reason, branch}. `exhausted` is
    True iff the FINAL DynamoDB call had no LastEvaluatedKey -- the only
    proof the walk covered everything. `truncated_reason` is "pages",
    "time", or None (exhausted). Budget checks happen AFTER each raw page
    is fetched and its rows folded in (mirroring the O1 loop): a walk
    always makes at least one raw call, and `rows` always reflects exactly
    what was walked before the tripped bound, never a partial page.
    """
    ddb = _get_ddb()
    max_raw_pages = CENSUS_MAX_RAW_PAGES if max_raw_pages is None else max_raw_pages
    wall_clock_ms = CENSUS_WALL_CLOCK_MS if wall_clock_ms is None else wall_clock_ms
    clock = clock or time.monotonic
    started = clock()

    if record_type and record_type in _RECORD_TYPES:
        # GSI branch (D6): order is left unspecified -- no GSI change, no
        # forced base-table walk.
        branch = "gsi"
        kwargs: Dict[str, Any] = {
            "TableName": DYNAMODB_TABLE,
            "IndexName": "project-type-index",
            "KeyConditionExpression": "project_id = :pid AND record_type = :rtype",
            "ExpressionAttributeValues": {
                ":pid": _ser_s(project_id),
                ":rtype": _ser_s(record_type),
            },
            "ProjectionExpression": "project_id, record_id, record_type, #st, title, updated_at, item_id",
            "ExpressionAttributeNames": {"#st": "status"},
            "Limit": _CENSUS_RAW_PAGE_LIMIT,
        }
        filter_parts = []
        if status_filter:
            filter_parts.append("#st = :st")
            kwargs["ExpressionAttributeValues"][":st"] = _ser_s(status_filter)
        _add_checkout_state_ne_filter(
            checkout_state_ne, filter_parts, kwargs["ExpressionAttributeNames"],
            kwargs["ExpressionAttributeValues"],
        )
        if filter_parts:
            kwargs["FilterExpression"] = " AND ".join(filter_parts)
    else:
        # Base-table branch (D6): record_id ascending -- order="record_id_asc".
        branch = "base"
        kwargs = {
            "TableName": DYNAMODB_TABLE,
            "KeyConditionExpression": "project_id = :pid",
            "ExpressionAttributeValues": {":pid": _ser_s(project_id)},
            "ProjectionExpression": "project_id, record_id, record_type, #st, title, updated_at, item_id",
            "ExpressionAttributeNames": {"#st": "status"},
            "Limit": _CENSUS_RAW_PAGE_LIMIT,
        }
        filter_parts = []
        if status_filter:
            filter_parts.append("#st = :st")
            kwargs["ExpressionAttributeValues"][":st"] = _ser_s(status_filter)
        if record_type:
            filter_parts.append("record_type = :rtype")
            kwargs["ExpressionAttributeValues"][":rtype"] = _ser_s(record_type)
        _add_checkout_state_ne_filter(
            checkout_state_ne, filter_parts, kwargs["ExpressionAttributeNames"],
            kwargs["ExpressionAttributeValues"],
        )
        if filter_parts:
            kwargs["FilterExpression"] = " AND ".join(filter_parts)

    rows: List[Dict[str, Any]] = []
    exhausted = False
    truncated_reason: Optional[str] = None
    raw_pages_fetched = 0

    while True:
        resp = ddb.query(**kwargs)
        raw_pages_fetched += 1
        last_evaluated_key = resp.get("LastEvaluatedKey")
        for raw in resp.get("Items", []):
            item = _deser_item(raw)
            rid = item.get("record_id", "")
            if isinstance(rid, str) and rid.startswith(_TRACKER_COUNTER_PREFIX):
                continue
            if item.get("record_type") == "escalation":
                # D5: escalations are counted ONLY through the dedicated
                # _census_escalation_walk (ENC-TSK-Q14-0C) second walk, never
                # through this general project-partition walk -- an
                # unfiltered base-branch walk shares the same partition as
                # escalation rows (record_id begins_with "escalation#") and
                # would otherwise double count them.
                continue
            if item.get("record_type") == "delivery_lease":
                # ENC-TSK-T66-0A: a delivery lease is authority state read by key, never a census subject.
                continue
            rows.append(item)

        if not last_evaluated_key:
            exhausted = True  # proof: DynamoDB walk exhausted
            break

        elapsed_ms = (clock() - started) * 1000
        if elapsed_ms > wall_clock_ms:
            truncated_reason = "time"  # unproven -- wall-clock budget hit
            break
        if raw_pages_fetched >= max_raw_pages:
            truncated_reason = "pages"  # unproven -- raw-page budget hit
            break

        kwargs["ExclusiveStartKey"] = last_evaluated_key

    return {
        "rows": rows,
        "exhausted": exhausted,
        "truncated_reason": truncated_reason,
        "branch": branch,
        "raw_pages_fetched": raw_pages_fetched,
    }


def _census_item_id(row: Dict[str, Any]) -> str:
    """ENC-TSK-Q27: caller-facing item id for a census row (e.g. 'ENC-TSK-L80').

    A census row's `record_id` is the RAW DynamoDB sort key
    (`<record_type>#<item_id>`, e.g. 'task#ENC-TSK-L80') -- internal key
    material _encode_list_cursor mints page cursors from (O1.1), never
    something a caller should see in `pages[].first/last.id` or the `ids`
    payload field. This is the one place those caller-facing ids get
    derived, so every emission point (`_census_pages` anchors,
    `_handle_list_census`'s `ids`) goes through it identically -- including
    for escalation rows ('escalation#ENC-ESC-0001' -> 'ENC-ESC-0001'), which the
    same generic prefix-strip handles with no special-casing.

    Prefers the row's own `item_id` attribute when `_census_walk` /
    `_census_escalation_walk` projected it (real tracker records always
    carry one, minted by `_next_record_id`). Falls back to splitting
    `record_id` on the FIRST '#' when `item_id` is absent or empty --
    covers rows from a caller/test that didn't project it, and any legacy
    row that predates the attribute. Falls back to the raw `record_id`
    unchanged when it carries no '#' at all (defensive; every real
    record_id is prefixed).
    """
    item_id = row.get("item_id")
    if item_id:
        return str(item_id)
    rid = str(row.get("record_id") or "")
    return rid.split("#", 1)[1] if "#" in rid else rid


def _census_pages(rows: List[Dict[str, Any]], page_size: int, branch: str) -> List[Dict[str, Any]]:
    """ENC-TSK-Q14 (O2.2): slice a completed _census_walk's rows into page anchors.

    Anchors are computed directly from `rows` -- the same rows census
    already walked -- never re-queried. `page_size` is capped the same way
    as _handle_list_records (min 1, raw max 200). Page k's `cursor` is the
    O1.1 (_encode_list_cursor) encoding of the LAST row of page k-1, so
    feeding it to _handle_list_records resumes exactly at page k's first
    row (cross-tested against the O1.2 route) -- `_encode_list_cursor`
    reads `row["record_id"]` directly (the raw sort key, unaffected by
    ENC-TSK-Q27) so this replay is untouched by the id-normalization below.
    Page 0's cursor is None -- there is no prior row to encode. `first`/
    `last` carry ONLY id, status, title (D placeholder in o2_spec.md),
    never the full row -- `id` is the caller-facing item id
    (`_census_item_id`, ENC-TSK-Q27), never the raw record_id sort key.
    """
    page_size = max(1, min(page_size, 200))
    pages: List[Dict[str, Any]] = []
    prev_cursor: Optional[str] = None
    for start in range(0, len(rows), page_size):
        chunk = rows[start:start + page_size]
        if not chunk:
            continue
        first, last = chunk[0], chunk[-1]
        pages.append({
            "cursor": prev_cursor,
            "first": {
                "id": _census_item_id(first),
                "status": first.get("status"),
                "title": first.get("title"),
            },
            "last": {
                "id": _census_item_id(last),
                "status": last.get("status"),
                "title": last.get("title"),
            },
            "n": len(chunk),
        })
        prev_cursor = _encode_list_cursor(last, branch)
    return pages


def _census_escalation_walk(project_id: str, status_filter: str = "",
                             max_raw_pages: Optional[int] = None,
                             wall_clock_ms: Optional[int] = None, clock=None) -> Dict[str, Any]:
    """ENC-TSK-Q14 (O2.3): bounded raw walk counting a project's escalations.

    Reuses `_handle_escalation_list`'s own query shape (ENC-ISS-699:
    KeyConditionExpression begins_with(record_id, "escalation#")) but walks
    to exhaustion or a budget -- like _census_walk -- instead of truncating
    to a caller page_size. Only a count is needed here (census by_type),
    not the escalation bodies, so ProjectionExpression trims to record_id
    (plus #st when `status_filter` is set, so the FilterExpression below has
    something to evaluate against).

    `status_filter` (review fix, ENC-TSK-Q14-0C): applied as a raw
    `#st = :st` FilterExpression exactly like the plain-list route
    (_handle_list_records / _census_walk) applies its own `status_filter`
    -- no vocabulary validation against `_ESCALATION_STATUSES` here, same
    as the primary census walk never validates a task/issue status value.
    Before this fix, this walk ignored the caller's status filter entirely,
    so a `mode=census` request with `status=...` silently counted
    escalations of every status while the primary walk correctly filtered
    -- contradicting the "status filter applies inside the walk exactly as
    the list route" contract in `_handle_list_census`'s docstring.

    `max_raw_pages <= 0` (the caller has no budget left, e.g. the primary
    walk already spent it all) short-circuits to a single deterministic
    not-exhausted result with zero DynamoDB calls -- there is nothing left
    to spend, so there is no reason to make one doomed call first.

    Returns {count, exhausted, truncated_reason}. Same exhaustion/budget
    semantics as _census_walk.

    ENC-TSK-Q27: this walk returns only a count, never row/id data, so
    there is no `_census_item_id` normalization to apply here today --
    `_handle_list_census`'s `ids` payload field is built from the PRIMARY
    walk's `rows` alone (`_census_collect`'s `rows` never includes
    escalation rows, D5), and this walk's own raw 'escalation#ENC-ESC-...'
    record_ids never reach a caller. If this walk is ever extended to
    surface escalation rows/ids, they go through `_census_item_id` exactly
    like primary-walk rows -- the helper is prefix-agnostic (it strips up
    to the first '#' regardless of record_type), so 'escalation#ENC-ESC-0001'
    normalizes to 'ENC-ESC-0001' with no escalation-specific casing needed.
    """
    max_raw_pages = CENSUS_MAX_RAW_PAGES if max_raw_pages is None else max_raw_pages
    wall_clock_ms = CENSUS_WALL_CLOCK_MS if wall_clock_ms is None else wall_clock_ms

    if not ENABLE_ESCALATION_PRIMITIVE:
        # Nothing to walk -- the escalation primitive itself is off, not a
        # budget/data question. Treat as a trivially exhausted empty walk.
        return {"count": 0, "exhausted": True, "truncated_reason": None}

    if max_raw_pages <= 0:
        return {"count": 0, "exhausted": False, "truncated_reason": "pages"}

    ddb = _get_ddb()
    clock = clock or time.monotonic
    started = clock()

    kwargs: Dict[str, Any] = {
        "TableName": DYNAMODB_TABLE,
        "KeyConditionExpression": "project_id = :pid AND begins_with(record_id, :esc_prefix)",
        "ExpressionAttributeValues": {
            ":pid": _ser_s(project_id),
            ":esc_prefix": _ser_s("escalation#"),
        },
        "ProjectionExpression": "record_id",
        "Limit": _CENSUS_RAW_PAGE_LIMIT,
    }
    if status_filter:
        kwargs["FilterExpression"] = "#st = :st"
        kwargs["ExpressionAttributeNames"] = {"#st": "status"}
        kwargs["ExpressionAttributeValues"][":st"] = _ser_s(status_filter)

    count = 0
    exhausted = False
    truncated_reason: Optional[str] = None
    raw_pages_fetched = 0

    while True:
        resp = ddb.query(**kwargs)
        raw_pages_fetched += 1
        last_evaluated_key = resp.get("LastEvaluatedKey")
        count += len(resp.get("Items", []))

        if not last_evaluated_key:
            exhausted = True
            break

        elapsed_ms = (clock() - started) * 1000
        if elapsed_ms > wall_clock_ms:
            truncated_reason = "time"
            break
        if raw_pages_fetched >= max_raw_pages:
            truncated_reason = "pages"
            break

        kwargs["ExclusiveStartKey"] = last_evaluated_key

    return {"count": count, "exhausted": exhausted, "truncated_reason": truncated_reason}


def _census_collect(project_id: str, record_type: str = "", status_filter: str = "",
                     max_raw_pages: Optional[int] = None, wall_clock_ms: Optional[int] = None,
                     escalation_max_raw_pages: Optional[int] = None,
                     escalation_wall_clock_ms: Optional[int] = None,
                     clock=None, checkout_state_ne: str = "") -> Dict[str, Any]:
    """ENC-TSK-Q14 (O2.3): primary census walk + (in-scope) escalation walk, merged.

    D5: the escalation second walk runs when there is no `type` filter, or
    `type == "escalation"` -- any other explicit type filter omits it
    entirely (by_type then carries only that one type; no escalation walk,
    no wasted DynamoDB calls). `type == "escalation"` skips the *primary*
    walk instead (there is nothing for it to usefully find -- see
    _census_walk's own escalation-row exclusion) and relies solely on the
    escalation walk for both `by_type["escalation"]` and `count`.

    Escalation and primary-walk rows never overlap (_census_walk excludes
    escalation rows the same way it excludes counter rows), so by_type's
    two contributions are always additive, never double-counted.

    `status_filter` (review fix, ENC-TSK-Q14-0C) is passed to BOTH walks --
    the primary walk already applied it; it is now also forwarded to
    `_census_escalation_walk` whenever the escalation walk runs, so a
    status-filtered census never silently mixes a filtered primary count
    with an unfiltered escalation count under one `count`/`by_type`.

    `checkout_state_ne` (ENC-TSK-Q14, M36 tile/Feed invariant) is forwarded
    to the PRIMARY walk only (`_census_walk`) -- never to
    `_census_escalation_walk`. Escalation records carry no `checkout_state`
    attribute at all (they are never checked out), so
    `attribute_not_exists(checkout_state) OR checkout_state <> :csne`
    would always evaluate true for every escalation row regardless of the
    value given; forwarding it would be a no-op at best and a wasted
    FilterExpression at worst. The escalation walk is documented here as
    intentionally unaffected by this parameter.

    Budget sharing ("under the remaining budget", per o2_spec.md O2.3):
    unless `escalation_max_raw_pages`/`escalation_wall_clock_ms` are given
    explicitly (tests use this to force deterministic truncation), the
    escalation walk gets whatever raw-page/wall-clock budget the primary
    walk did not spend out of the shared CENSUS_MAX_RAW_PAGES /
    CENSUS_WALL_CLOCK_MS (or caller-supplied `max_raw_pages`/
    `wall_clock_ms`) totals.

    When the escalation walk truncates, its rows are excluded from `count`
    and `by_type` entirely (D5) -- `excluded_types` is set to
    `["escalation"]` and `count_truncated` is forced true, independent of
    whether the primary walk itself was exhausted.

    Returns {rows, exhausted, truncated_reason, branch, by_type, count,
    count_truncated, excluded_types}. `rows` never contains escalation
    rows -- O2.2 page anchors are built from `rows` alone, matching D5's
    "escalation rows excluded from ... pages".
    """
    record_type = str(record_type or "").strip()
    status_filter = str(status_filter or "").strip()
    clock = clock or time.monotonic
    started = clock()

    total_max_raw_pages = CENSUS_MAX_RAW_PAGES if max_raw_pages is None else max_raw_pages
    total_wall_clock_ms = CENSUS_WALL_CLOCK_MS if wall_clock_ms is None else wall_clock_ms

    if record_type == "escalation":
        primary = {
            "rows": [], "exhausted": True, "truncated_reason": None,
            "branch": "base", "raw_pages_fetched": 0,
        }
    else:
        primary = _census_walk(
            project_id, record_type=record_type, status_filter=status_filter,
            max_raw_pages=total_max_raw_pages, wall_clock_ms=total_wall_clock_ms, clock=clock,
            checkout_state_ne=checkout_state_ne,
        )

    by_type: Dict[str, int] = {}
    for row in primary["rows"]:
        rt = row.get("record_type")
        if rt:
            by_type[rt] = by_type.get(rt, 0) + 1

    excluded_types: List[str] = []
    escalation_truncated = False
    include_escalations = (not record_type) or record_type == "escalation"

    if include_escalations:
        if escalation_max_raw_pages is None:
            escalation_max_raw_pages = max(total_max_raw_pages - primary["raw_pages_fetched"], 0)
        if escalation_wall_clock_ms is None:
            elapsed_ms = (clock() - started) * 1000
            escalation_wall_clock_ms = max(total_wall_clock_ms - elapsed_ms, 0)

        esc = _census_escalation_walk(
            project_id, status_filter=status_filter, max_raw_pages=escalation_max_raw_pages,
            wall_clock_ms=escalation_wall_clock_ms, clock=clock,
        )
        if esc["exhausted"]:
            by_type["escalation"] = esc["count"]
        else:
            excluded_types.append("escalation")
            escalation_truncated = True

    count = sum(by_type.values())

    return {
        "rows": primary["rows"],
        "exhausted": primary["exhausted"],
        "truncated_reason": primary["truncated_reason"],
        "branch": primary["branch"],
        "by_type": by_type,
        "count": count,
        "count_truncated": (not primary["exhausted"]) or escalation_truncated,
        "excluded_types": excluded_types,
    }


_CENSUS_VALID_TYPES = _RECORD_TYPES | {"escalation"}


def _handle_list_census(project_id: str, query_params: Dict) -> Dict:
    """GET /{project}?mode=census — ENC-TSK-Q14 (O2.4) payload assembly.

    Ties together the O2.1-O2.3 pieces (_census_collect: primary + escalation
    walk; _census_pages: page anchors) into the tracker.census response
    contract (governance_data_dictionary.json tracker.census, ENC-TSK-Q14-0E):

        {count, count_truncated, exhausted, pages, page_size, as_of, order,
         by_type, ids?, ids_inline_cap: 500, excluded_types?}

    Deliberately NO `records` key -- this is a bounded summary (D3), not a
    page of records; a caller wanting the actual rows follows `pages[k]
    .cursor` into the ordinary _handle_list_records route. `ids` is present
    iff `count <= ids_inline_cap` (500, D-placeholder in decisions.md) --
    the full list of primary-walk ITEM ids (`_census_item_id`,
    ENC-TSK-Q27 -- e.g. 'ENC-TSK-L80', never the raw
    '<record_type>#<item_id>' DynamoDB sort key), omitted entirely
    otherwise rather than silently truncated (a caller must not mistake a
    capped `ids` list for a complete one). `order` follows D6 (typed GSI branch:
    "unspecified"; untyped base-table branch: "record_id_asc"). `as_of`
    follows D4 -- watermark kind "wall_clock+max_updated_at", `started_at`
    captured before either walk runs, `max_updated_at` the maximum
    `updated_at` observed across every primary-walk row (escalation rows
    are not part of the watermark scan). Status filter applies inside the
    walk exactly as the plain-list route (D3/D5: unchanged FilterExpression
    semantics, just walked to a budget instead of a caller page).
    `checkout_state_ne` (ENC-TSK-Q14, M36 tile/Feed invariant) applies the
    same way, inside the primary walk only -- see _census_collect's
    docstring.
    """
    record_type = str(query_params.get("type") or "").strip()
    if record_type and record_type not in _CENSUS_VALID_TYPES:
        return _error(
            400,
            f"Unknown type filter '{record_type}' for census mode. "
            f"Allowed: {sorted(_CENSUS_VALID_TYPES)}",
        )
    status_filter = str(query_params.get("status") or "").strip()
    # ENC-TSK-Q14 (M36 tile/Feed invariant): forwarded to _census_collect's
    # primary walk only -- see _census_collect's docstring for why the
    # escalation walk is unaffected.
    checkout_state_ne = str(query_params.get("checkout_state_ne") or "").strip()
    try:
        page_size = max(1, min(int(query_params.get("page_size", "50")), 200))
    except (TypeError, ValueError):
        page_size = 50

    started_at = _now_z()
    result = _census_collect(
        project_id, record_type=record_type, status_filter=status_filter,
        checkout_state_ne=checkout_state_ne,
    )

    rows = result["rows"]
    pages = _census_pages(rows, page_size, result["branch"])

    max_updated_at = ""
    for row in rows:
        updated_at = row.get("updated_at") or ""
        if isinstance(updated_at, str) and updated_at > max_updated_at:
            max_updated_at = updated_at

    order = "unspecified" if result["branch"] == "gsi" else "record_id_asc"

    payload: Dict[str, Any] = {
        "count": result["count"],
        "count_truncated": result["count_truncated"],
        "exhausted": result["exhausted"],
        "pages": pages,
        "page_size": page_size,
        "as_of": {
            "kind": "wall_clock+max_updated_at",
            "started_at": started_at,
            "max_updated_at": max_updated_at,
        },
        "order": order,
        "by_type": result["by_type"],
        "ids_inline_cap": _CENSUS_IDS_INLINE_CAP,
    }
    if result["count"] <= _CENSUS_IDS_INLINE_CAP:
        payload["ids"] = [_census_item_id(row) for row in rows]
    if result["excluded_types"]:
        payload["excluded_types"] = result["excluded_types"]

    return _response(200, payload)


def _handle_list_records(project_id: str, query_params: Dict) -> Dict:
    """GET /{project} — list records with optional type/status filters.

    ENC-TSK-F56 §6: paginated to prevent Lambda 413 on response-too-large.
    Lambda max response is 6MB; a project with 700+ records regularly exceeded
    that. Caps at page_size (default 50, max 200) and returns next_cursor when
    more records remain. Prior behavior exhausted LastEvaluatedKey and returned
    everything, causing the pre-existing 413 surfaced during the 2026-04-20
    io-override session.

    ENC-TSK-Q13 (O1.2): the cursor is now a value-based boundary (see
    _encode_list_cursor/_decode_list_cursor) built from the last item this
    call actually RETURNED, never a raw DynamoDB LastEvaluatedKey. The old
    version had two honesty bugs mirroring ENC-ISS-699's escalation-list
    fix:

      1. When a single query() response already held >= page_size raw items
         *and* was DynamoDB's last page (no LastEvaluatedKey), the old loop
         condition (`len(items) < page_size`) never re-entered, so the
         `if len(items) >= page_size: encode cursor` branch inside the loop
         never ran either -- no cursor was ever emitted even though `items`
         had already been silently trimmed to page_size, discarding
         whatever came after in that same raw page.
      2. The cursor (when emitted at all) was the raw LastEvaluatedKey of
         whichever raw page happened to trip the page_size threshold --
         positioned after everything DynamoDB had scanned so far, not after
         everything this call actually returned to the caller. Combined
         with (1) this meant a caller could lose rows with no signal.

    Loop invariant here: keep pulling raw pages (bounded by
    _LIST_RECORDS_MAX_RAW_PAGES) until either (a) accumulated items exceed
    page_size -- proof at least one more match exists past the page
    boundary, (b) DynamoDB reports no LastEvaluatedKey -- proof the walk is
    exhausted, or (c) the raw-page budget runs out with LastEvaluatedKey
    still present -- unproven, so next_cursor is still emitted (from the
    last returned item, or -- if zero rows matched this call at all -- from
    the last EVALUATED key re-encoded through the codec so the walk can
    resume) and page_truncated: true is set. A response with no next_cursor
    is therefore always provably exhausted.
    """
    # ENC-TSK-Q14 (O2.4): `mode=census` dispatches to the bounded summary
    # walk instead of a paginated record list -- checked before anything
    # else touches DynamoDB. Any mode value other than the default ("",
    # meaning plain list) or "census" is a 400, never a silent plain list
    # (o2_acs.md: "unknown mode values -> 400 envelope").
    mode = str(query_params.get("mode") or "").strip()
    if mode and mode != "census":
        return _error(400, f"Unknown mode '{mode}'. Supported: census.")
    if mode == "census":
        return _handle_list_census(project_id, query_params)

    # ENC-TSK-R35 (C3.2 / A11): count-style requests need no rows -> census;
    # then resolve the row projection (compact default behind the flag).
    compact_on = _list_compact_enabled()
    if _is_list_count_request(query_params, compact_on):
        return _handle_list_census(project_id, query_params)
    proj_mode, proj_attrs, proj_fields, proj_err = _resolve_list_projection(query_params, compact_on)
    if proj_err is not None:
        return proj_err

    ddb = _get_ddb()
    record_type = query_params.get("type", "")
    status_filter = query_params.get("status", "")
    # ENC-TSK-Q14 (M36 tile/Feed invariant): rows whose checkout_state
    # equals this value are excluded INSIDE the walk (FilterExpression),
    # applied identically here and in the census primary walk
    # (_census_walk) via the shared _add_checkout_state_ne_filter helper --
    # see that helper's docstring for the exact clause and rationale.
    checkout_state_ne = query_params.get("checkout_state_ne", "")
    try:
        page_size = max(1, min(
            int(query_params.get("page_size", str(_LIST_DEFAULT_PAGE_SIZE))),
            _LIST_MAX_PAGE_SIZE,
        ))
    except (TypeError, ValueError):
        page_size = _LIST_DEFAULT_PAGE_SIZE
    cursor = query_params.get("next_cursor", "")

    try:
        if record_type and record_type in _RECORD_TYPES:
            # Query using GSI (project-type-index: HASH project_id, RANGE
            # record_type). LastEvaluatedKey/ExclusiveStartKey for a GSI
            # query carries the index's own key (project_id, record_type)
            # PLUS the base table's primary key (project_id, record_id) --
            # DynamoDB requires the base key to disambiguate position within
            # the index. That's why the gsi-branch cursor payload carries
            # record_type (`t`) alongside project_id/record_id.
            branch = "gsi"
            kwargs: Dict[str, Any] = {
                "TableName": DYNAMODB_TABLE,
                "IndexName": "project-type-index",
                "KeyConditionExpression": "project_id = :pid AND record_type = :rtype",
                "ExpressionAttributeValues": {
                    ":pid": _ser_s(project_id),
                    ":rtype": _ser_s(record_type),
                },
                "Limit": page_size,
            }
            filter_parts = []
            expr_names: Dict[str, str] = {}
            if status_filter:
                filter_parts.append("#st = :st")
                expr_names["#st"] = "status"
                kwargs["ExpressionAttributeValues"][":st"] = _ser_s(status_filter)
            _add_checkout_state_ne_filter(
                checkout_state_ne, filter_parts, expr_names, kwargs["ExpressionAttributeValues"],
            )
            if filter_parts:
                kwargs["FilterExpression"] = " AND ".join(filter_parts)
            if expr_names:
                kwargs["ExpressionAttributeNames"] = expr_names
        else:
            # Query all records for project (base table: HASH project_id,
            # RANGE record_id). No GSI change (D6): this branch's sort order
            # is record_id ascending, unmodified.
            branch = "base"
            kwargs = {
                "TableName": DYNAMODB_TABLE,
                "KeyConditionExpression": "project_id = :pid",
                "ExpressionAttributeValues": {":pid": _ser_s(project_id)},
                "Limit": page_size,
            }
            filter_parts = []
            expr_names: Dict[str, str] = {}
            if status_filter:
                filter_parts.append("#st = :st")
                expr_names["#st"] = "status"
                kwargs["ExpressionAttributeValues"][":st"] = _ser_s(status_filter)
            if record_type:
                filter_parts.append("record_type = :rtype")
                kwargs["ExpressionAttributeValues"][":rtype"] = _ser_s(record_type)
            _add_checkout_state_ne_filter(
                checkout_state_ne, filter_parts, expr_names, kwargs["ExpressionAttributeValues"],
            )
            if filter_parts:
                kwargs["FilterExpression"] = " AND ".join(filter_parts)
            if expr_names:
                kwargs["ExpressionAttributeNames"] = expr_names

        if proj_attrs:
            _apply_list_projection(kwargs, proj_attrs)

        if cursor:
            try:
                decoded_cursor = _decode_list_cursor(cursor, branch, record_type)
            except ListCursorBranchMismatch:
                raise
            except Exception:
                return _error(400, "Invalid next_cursor")
            exclusive_start: Dict[str, Any] = {
                "project_id": _ser_s(decoded_cursor["p"]),
                "record_id": _ser_s(decoded_cursor["r"]),
            }
            if branch == "gsi":
                exclusive_start["record_type"] = _ser_s(decoded_cursor["t"])
            kwargs["ExclusiveStartKey"] = exclusive_start

        items: List[Dict[str, Any]] = []
        page_truncated = False
        last_evaluated_key: Optional[Dict[str, Any]] = None
        raw_pages_fetched = 0
        while True:
            resp = ddb.query(**kwargs)
            items.extend(resp.get("Items", []))
            raw_pages_fetched += 1
            last_evaluated_key = resp.get("LastEvaluatedKey")
            if len(items) > page_size:
                break  # proof: at least one more match exists past page_size
            if not last_evaluated_key:
                break  # proof: DynamoDB walk exhausted
            if raw_pages_fetched >= _LIST_RECORDS_MAX_RAW_PAGES:
                page_truncated = True
                break  # unproven -- budget hit, more may still exist
            kwargs["ExclusiveStartKey"] = last_evaluated_key

        next_cursor = ""
        if len(items) > page_size:
            visible_raw = items[:page_size]
            next_cursor = _encode_list_cursor(_deser_item(visible_raw[-1]), branch)
        elif last_evaluated_key:
            visible_raw = items
            if visible_raw:
                next_cursor = _encode_list_cursor(_deser_item(visible_raw[-1]), branch)
            else:
                # Zero rows matched this call, budget hit -- re-encode the
                # last EVALUATED key (not a returned item) so the walk can
                # still resume past everything already scanned.
                next_cursor = _encode_list_cursor(_deser_item(last_evaluated_key), branch)
        else:
            visible_raw = items

        # Deserialize and filter out counter records.
        records = []
        for raw in visible_raw:
            item = _deser_item(raw)
            if item.get("record_type") in ("counter", "delivery_lease"):
                # counters are bookkeeping; a delivery lease (ENC-TSK-T66-0A) is authority state read by key
                continue
            if proj_fields is not None:
                # A11 explicit-fields-exact: key attrs fetched only for the
                # cursor/counter logic are dropped unless requested.
                item = {k: item[k] for k in proj_fields if k in item}
            records.append(item)

        payload: Dict[str, Any] = {
            "success": True,
            "records": records,
            "count": len(records),
            "page_size": page_size,
        }
        if proj_mode != "full":
            # A11: a projected response is never silent about being projected.
            payload["projection"] = proj_mode
            if proj_fields is not None:
                payload["fields"] = proj_fields
        if next_cursor:
            payload["next_cursor"] = next_cursor
        if page_truncated:
            payload["page_truncated"] = True
        return _response(200, payload)

    except ListCursorBranchMismatch:
        # ENC-TSK-Q13 (O1.3): a cursor minted on the other branch (base
        # table walk vs project-type-index walk) is caller/version skew,
        # not a decode failure or a server error -- surface it as a 400
        # with enough self-correcting guidance to retry, same as every
        # other operator-facing 400 in this file (see document_api's
        # recommended_next_actions convention).
        return _error(
            400,
            "next_cursor was issued for a different list query (base table "
            "vs project-type-index) than this request. Restart the walk "
            "without a cursor.",
            code="CURSOR_BRANCH_MISMATCH",
            retryable=False,
            recommended_next_actions=["restart the walk without a cursor"],
        )
    except Exception as exc:
        logger.error("list failed: %s", exc)
        return _error(500, "Database query failed.")


def _handle_pending_updates(query_params: Dict) -> Dict:
    """GET /pending-updates — list records with non-empty update notes."""
    ddb = _get_ddb()
    project_id = query_params.get("project", "")
    scan_all = query_params.get("all", "").lower() in ("true", "1", "yes")

    try:
        if project_id and not scan_all:
            kwargs: Dict[str, Any] = {
                "TableName": DYNAMODB_TABLE,
                "KeyConditionExpression": "project_id = :pid",
                "FilterExpression": "attribute_exists(#upd) AND #upd <> :empty AND record_type <> :counter",
                "ExpressionAttributeNames": {"#upd": "update"},
                "ExpressionAttributeValues": {
                    ":pid": _ser_s(project_id),
                    ":empty": _ser_s(""),
                    ":counter": _ser_s("counter"),
                },
            }
            items = []
            while True:
                resp = ddb.query(**kwargs)
                items.extend(resp.get("Items", []))
                if not resp.get("LastEvaluatedKey"):
                    break
                kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]
        else:
            kwargs = {
                "TableName": DYNAMODB_TABLE,
                "FilterExpression": "attribute_exists(#upd) AND #upd <> :empty AND record_type <> :counter",
                "ExpressionAttributeNames": {"#upd": "update"},
                "ExpressionAttributeValues": {
                    ":empty": _ser_s(""),
                    ":counter": _ser_s("counter"),
                },
            }
            items = []
            while True:
                resp = ddb.scan(**kwargs)
                items.extend(resp.get("Items", []))
                if not resp.get("LastEvaluatedKey"):
                    break
                kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]

        records = [_deser_item(raw) for raw in items]
        return _response(200, {"success": True, "records": records, "count": len(records)})

    except Exception as exc:
        logger.error("pending_updates failed: %s", exc)
        return _error(500, "Database query failed.")


# ---------------------------------------------------------------------------
# ENC-FTR-056: Hierarchical Sub-Task ID Decision Layer
# ---------------------------------------------------------------------------
# _should_use_hierarchical_id() heuristic rules (advisory — not yet enforced):
#
# 1. Caller explicitly sets is_child=True and parent_task_id — always use
#    hierarchical ID generation (_next_subtask_suffix).
# 2. If a coordination dispatch creates tasks under a feature's primary_task,
#    it MAY set is_child=True to create sub-tasks rather than siblings.
# 3. When the agent plan-capture protocol creates a task tree, the root task
#    uses _next_record_id() and child tasks use is_child=True with the root
#    as parent_task_id.
# 4. Manual / PWA-created tasks default to is_child=False (standard IDs).
# 5. Sub-task IDs are only valid for record_type="task". Attempting is_child
#    on features, issues, or lessons returns a 400 validation error.
# 6. The parent_task_id may itself be a sub-task (ENC-TSK-001-0A), but the
#    parent_root used for counter scoping is always the 3-segment root
#    (ENC-TSK-001), keeping all children flat under the same root.
# ---------------------------------------------------------------------------


class _CreateIdExhausted(Exception):
    """No unique record ID could be allocated within _TRACKER_CREATE_MAX_ATTEMPTS."""


@_wa_timed("t_counter_ms")
def _s28_counter_observe(project_id: str, record_type: str, parent_root: str) -> Dict[str, Any]:
    """ENC-TSK-S28-0D: consistent read of the ID counter (observed value, no increment)."""
    suffix = f"subtask#{parent_root}" if parent_root else record_type
    ckey = {"project_id": _ser_s(project_id), "record_id": _ser_s(f"{_TRACKER_COUNTER_PREFIX}{suffix}")}
    row = _get_ddb().get_item(TableName=DYNAMODB_TABLE, Key=ckey, ConsistentRead=True).get("Item")
    if row and "next_num" in row:
        return {"key": ckey, "observed": int(row["next_num"]["N"]), "exists": True}
    seed = 0 if (row or parent_root) else _max_existing_number(project_id, record_type)
    return {"key": ckey, "observed": seed, "exists": False}


def _s28_counter_op(ctr: Dict[str, Any], new_num: int, item_label: str) -> Dict:
    vals: Dict[str, Any] = {
        ":new": {"N": str(new_num)}, ":now": _ser_s(_now_z()),
        ":ctype": _ser_s("counter"), ":cid": _ser_s(item_label),
    }
    if ctr["exists"]:
        cond = "next_num = :obs"
        vals[":obs"] = {"N": str(ctr["observed"])}
    else:
        cond = "attribute_not_exists(next_num)"
    return {"Update": {
        "TableName": DYNAMODB_TABLE, "Key": ctr["key"],
        "UpdateExpression": (
            "SET next_num = :new, updated_at = :now, created_at = if_not_exists(created_at, :now), "
            "record_type = if_not_exists(record_type, :ctype), item_id = if_not_exists(item_id, :cid)"
        ),
        "ConditionExpression": cond, "ExpressionAttributeValues": vals,
    }}


def _s28_create_commit(
    project_id: str, record_type: str, item: Dict[str, Dict], receipt_for: Any, *,
    prefix: str, is_child: bool, parent_upper: str, fixed_id: str, idem_key: str, provider: str,
) -> Tuple[str, str, str]:
    """ENC-TSK-S28-0D: counter + record + audit item (+ idempotency marker) in ONE TransactWriteItems.

    Returns (new_id, sort_key, receipt_body). Raises _IdemReplay when the key already committed.
    """
    parent_root = "-".join(parent_upper.split("-")[:3]) if (is_child and parent_upper) else ""
    type_suffix = _TRACKER_TYPE_SUFFIX.get(record_type, "TSK")
    skip = counter_conflicts = 0
    for _attempt in range(1, _TRACKER_CREATE_MAX_ATTEMPTS + 1):
        ops: List[Dict] = []
        labels: List[str] = []
        if fixed_id:
            new_id = fixed_id
        else:
            ctr = _s28_counter_observe(project_id, record_type, parent_root)
            new_num = ctr["observed"] + 1 + skip
            if parent_root:
                n = new_num - 1  # zero-based sub-task suffix, as _next_subtask_suffix
                if n >= _SUBTASK_SUFFIX_CAPACITY:
                    raise ValueError(
                        f"Sub-task capacity exhausted for parent {parent_root}. "
                        f"Maximum is {_SUBTASK_SUFFIX_CAPACITY} sub-tasks per parent."
                    )
                new_id = f"{parent_root}-{n // 26}{chr(ord('A') + n % 26)}"
                item["parent"] = _ser_s(parent_upper)
                label = f"COUNTER-SUBTASK-{parent_root}"
            else:
                new_id = f"{prefix}-{type_suffix}-{_encode_base36(new_num)}"
                label = f"COUNTER-{record_type.upper()}"
            ops.append(_s28_counter_op(ctr, new_num, label))
            labels.append("counter")
        sk = f"{record_type}#{new_id}"
        item["record_id"] = _ser_s(sk)
        item["item_id"] = _ser_s(new_id)
        receipt = json.dumps(receipt_for(new_id), default=str)
        rhash = _s28_receipt_hash(receipt)
        ops.append({"Put": {"TableName": DYNAMODB_TABLE, "Item": item,
                            "ConditionExpression": "attribute_not_exists(record_id)"}})
        labels.append("record")
        ops.append(_s28_audit_put(DYNAMODB_TABLE, "create", project_id, new_id, 201, rhash, provider))
        labels.append("audit")
        if idem_key:
            ops.append(_s28_marker_put(DYNAMODB_TABLE, project_id, idem_key, new_id, "create", 201, receipt, rhash))
            labels.append("marker")
        _wf_before_commit()
        try:
            _s28_commit(DYNAMODB_TABLE, ops)
            return new_id, sk, receipt
        except ClientError as exc:
            codes = _s28_txn_codes(exc)
            if codes is None:
                raise
            failed = {labels[i] for i, c in enumerate(codes) if c == "ConditionalCheckFailed" and i < len(labels)}
            if "marker" in failed:
                stored = _s28_idem_lookup(DYNAMODB_TABLE, project_id, idem_key)
                if stored is not None:
                    raise _IdemReplay(stored)
                raise
            if "counter" in failed:  # lost the counter race: re-observe and retry (bounded)
                counter_conflicts += 1
                if counter_conflicts > _S28_COUNTER_RETRIES:
                    raise
                continue
            if "record" in failed:  # counter behind existing records: skip past the collision
                skip += 1
                continue
            raise
    raise _CreateIdExhausted()


def _handle_create_record(
    project_id: str,
    record_type: str,
    body: Dict,
    event: Optional[Dict] = None,
) -> Dict:
    """POST /{project}/{type} — create a new tracker record."""
    # ENC-ISS-441 / ENC-TSK-J93: SCI enforcement gate — agent-origin record
    # creation (write_source.provider is a minted ENC-SES id) requires a valid
    # Session Claim ID before any validation or minting occurs. Non-agent
    # providers (github, system:arc-walker, Cognito subs, ...) pass unchanged.
    _sci_err = _sci_gate_for_request(body, event)
    if _sci_err:
        return _sci_err

    title = body.get("title", "").strip()
    if not title:
        return _tracker_create_validation_error(
            "Field 'title' is required.",
            record_type=record_type,
            missing_required_fields=["title"],
        )

    # ENC-TSK-F41 / DOC-546B896390EA §5: reject create-time writes to the
    # server-side-only counter fields before any other validation. closed_count
    # and checkout_count are stamped to 0 below for task records and incremented
    # exclusively by the tracker lifecycle handler. Guard runs early so client
    # attempts to seed these fields fail fast with HTTP 400 RESERVED_FIELD
    # rather than being silently dropped after the project-prefix lookup.
    for _w11_field in _W11_SERVER_STAMPED_TIMESTAMPS:
        if _w11_field in body:
            return _error(
                400,
                (
                    f"Field '{_w11_field}' is server-stamped and must not be "
                    f"supplied at create time. first_checked_out_at is stamped on "
                    f"the first checkout and closed_at on each close."
                ),
                code="RESERVED_FIELD",
                field=_w11_field,
                reason="server_side_only",
                rule_citation="ENC-TSK-S96-0A / DOC-B8285D689DAC section 1",
            )

    for _f41_field in _F41_RESERVED_COUNTER_FIELDS:
        if _f41_field in body:
            return _error(
                400,
                (
                    f"Field '{_f41_field}' is server-side only and must not be "
                    f"supplied at create time. It is initialized to 0 and "
                    f"incremented by the tracker lifecycle handler."
                ),
                code="RESERVED_FIELD",
                field=_f41_field,
                reason="server_side_only",
                rule_citation="ENC-TSK-F41 / DOC-546B896390EA §5",
            )

    for _scope_field in component_scope.SCOPE_FIELDS:
        if _scope_field in body:
            return _scope_field_refusal(_scope_field)

    # ENC-TSK-U27-0B (R4.3, I7): a task names live components, and only its own project's
    # documentation component. Refuses only when ownership-mode#* says enforce.
    if record_type == "task" and body.get("components") is not None:
        _, _components_refused = component_scope.check_components(
            _get_ddb(), COMPONENTS_TABLE, body.get("components"),
            project_id=project_id, point="tracker.create",
        )
        if _components_refused:
            return _error(
                400, _components_refused["message"], code=_components_refused["code"],
                **_components_refused["details"],
            )

    priority = body.get("priority")
    description = str(body.get("description") or "")
    assigned_to = str(body.get("assigned_to") or "")
    status = str(body.get("status") or _DEFAULT_STATUS.get(record_type, "open"))
    severity = str(body.get("severity") or "")
    hypothesis = str(body.get("hypothesis") or "")
    technical_notes = str(body.get("technical_notes") or "")
    location_hint = str(body.get("location_hint") or "")
    success_metrics = body.get("success_metrics") or []
    related_str = body.get("related", "")
    user_story = str(body.get("user_story") or "").strip()
    category = str(body.get("category") or "").strip()
    intent = str(body.get("intent") or "").strip()
    evidence = body.get("evidence") or []
    primary_task = str(body.get("primary_task") or "").strip()
    coordination = body.get("coordination", False)
    coordination_request_id = str(body.get("coordination_request_id") or "").strip()
    dispatch_id = str(body.get("dispatch_id") or "").strip()
    is_child = bool(body.get("is_child", False))
    parent_task_id = str(body.get("parent_task_id") or "").strip()
    # ENC-TSK-L06 AC-1: optional client-supplied idempotency key. A retry with the same
    # key returns the SAME record_id instead of allocating a new one (ID Service contract;
    # inert when enable_id_service_extraction is OFF).
    idempotency_key = str(body.get("idempotency_key") or "").strip()
    # ENC-TSK-S28-0D: a live idempotency marker returns the stored receipt byte-identical, no second write.
    _s28_key_val = _s28_idem_key(body)
    if _s28_key_val:
        _s28_stored = _s28_idem_lookup(DYNAMODB_TABLE, project_id, _s28_key_val)
        if _s28_stored is not None:
            return _s28_replay_response(_s28_stored)
    # ENC-TSK-C26 / ENC-ISS-175: read transition_type at create time so the
    # create-time-only sealed values (no_code, code_only per ENC-FTR-060) can
    # actually be applied. Field-level immutability is enforced separately by
    # the tracker.set handler at the field == "transition_type" branch.
    transition_type = str(body.get("transition_type") or "").strip().lower()

    # ENC-FTR-056: Validate is_child / parent_task_id pairing
    if is_child and not parent_task_id:
        return _tracker_create_validation_error(
            "is_child=true requires parent_task_id.",
            record_type=record_type,
            missing_required_fields=["parent_task_id"],
            governed_rules=["is_child=true requires parent_task_id to generate hierarchical ID."],
        )
    if not is_child and parent_task_id:
        return _tracker_create_validation_error(
            "parent_task_id provided without is_child=true.",
            record_type=record_type,
            governed_rules=["parent_task_id is only valid when is_child=true."],
        )
    if is_child and record_type != "task":
        return _tracker_create_validation_error(
            f"is_child is only valid for task records, not {record_type}.",
            record_type=record_type,
            governed_rules=["Hierarchical sub-task IDs are only supported for task records."],
        )
    # ENC-TSK-S96-0F (ENC-PLN-108 W1.6): the optional wave label. Task-only, same posture as is_child
    # directly above and transition_type below: HTTP 400 through _tracker_create_validation_error.
    # Rejected on any other record type whenever the key is present with a non-null value,
    # even an empty one, so a mis-routed create fails loudly rather than being dropped.
    wave = ""
    if body.get("wave") is not None:
        if record_type != "task":
            return _tracker_create_validation_error(
                f"wave is only valid for task records, not {record_type}.",
                record_type=record_type,
                governed_rules=["wave is an optional plan-wave label and is only meaningful on tasks (ENC-TSK-S96-0F)."],
            )
        wave, _wave_err = _normalize_wave(body.get("wave"))
        if _wave_err:
            return _tracker_create_validation_error(
                _wave_err,
                record_type=record_type,
                governed_rules=[
                    f"wave is an optional string of at most {_WAVE_MAX_LENGTH} characters with no control characters (ENC-TSK-S96-0F)."
                ],
            )
    if is_child and parent_task_id and "-TSK-" not in parent_task_id.upper():
        return _tracker_create_validation_error(
            f"parent_task_id must reference a task ID (contains -TSK-). Got: '{parent_task_id}'.",
            record_type=record_type,
            governed_rules=["parent_task_id must reference an existing task ID containing -TSK-."],
        )

    if dispatch_id:
        coordination = True
    if coordination and not coordination_request_id:
        return _tracker_create_validation_error(
            "coordination=true requires coordination_request_id.",
            record_type=record_type,
            missing_required_fields=["coordination_request_id"],
            governed_rules=["coordination=true requires coordination_request_id."],
        )

    # Acceptance criteria normalization.
    # ENC-ISS-181 / ENC-TSK-C50: Delegate to _normalize_acceptance_criteria_value()
    # so the CREATE path handles the same input shapes as PATCH — plain strings,
    # list-of-dicts with description/evidence/evidence_acceptance, and JSON-stringified
    # arrays. The previous `[str(x).strip() for x in raw_ac]` collapsed dict entries
    # to their Python repr() form and wrote that garbage into the description field.
    raw_ac = body.get("acceptance_criteria")
    acceptance_criteria: List[Any] = []
    if raw_ac not in (None, ""):
        normalized_ac, ac_err = _normalize_acceptance_criteria_value(record_type, raw_ac)
        if ac_err:
            return _tracker_create_validation_error(
                ac_err,
                record_type=record_type,
                missing_required_fields=["acceptance_criteria"],
                governed_rules=[ac_err],
            )
        acceptance_criteria = normalized_ac or []

    # Validation per record type
    if record_type == "task" and not acceptance_criteria:
        return _tracker_create_validation_error(
            "Task creation requires acceptance_criteria (min 1).",
            record_type=record_type,
            missing_required_fields=["acceptance_criteria"],
            governed_rules=["acceptance_criteria must contain at least one non-empty string for tasks."],
        )

    if record_type == "feature":
        if not user_story:
            return _tracker_create_validation_error(
                "Feature creation requires user_story.",
                record_type=record_type,
                missing_required_fields=["user_story"],
            )
        if not acceptance_criteria:
            return _tracker_create_validation_error(
                "Feature creation requires acceptance_criteria (min 1).",
                record_type=record_type,
                missing_required_fields=["acceptance_criteria"],
                governed_rules=["acceptance_criteria must contain at least one criterion for features."],
            )

    if record_type == "issue":
        if not isinstance(evidence, list) or len(evidence) == 0:
            return _tracker_create_validation_error(
                "Issue creation requires evidence (min 1 entry with description + steps_to_duplicate).",
                record_type=record_type,
                missing_required_fields=["evidence"],
                governed_rules=["evidence must contain at least one object with description and steps_to_duplicate."],
            )
        for i, ev in enumerate(evidence):
            if not isinstance(ev, dict):
                return _tracker_create_validation_error(
                    f"evidence[{i}] must be an object.",
                    record_type=record_type,
                    governed_rules=["Each evidence entry must be a JSON object."],
                )
            if not ev.get("description", "").strip():
                return _tracker_create_validation_error(
                    f"evidence[{i}].description is required.",
                    record_type=record_type,
                    missing_required_fields=[f"evidence[{i}].description"],
                )
            steps = ev.get("steps_to_duplicate")
            if not isinstance(steps, list) or len(steps) == 0:
                return _tracker_create_validation_error(
                    f"evidence[{i}].steps_to_duplicate requires at least one step.",
                    record_type=record_type,
                    missing_required_fields=[f"evidence[{i}].steps_to_duplicate"],
                    governed_rules=["steps_to_duplicate must be a non-empty array of reproduction steps."],
                )
        # ENC-TSK-805 / ENC-ISS-105: Soft-warn (not hard-block) on missing location context.
        # MCP clients may not yet expose hypothesis/technical_notes/location_hint params;
        # hard 400 blocks issue creation entirely. Ontology scoring already penalizes missing fields.
        location_context_warnings: List[str] = []
        if not hypothesis and not technical_notes:
            location_context_warnings.append(
                "Issue missing hypothesis and technical_notes — investigation efficiency may be reduced (ENC-TSK-805)."
            )
        if not location_hint:
            location_context_warnings.append(
                "Issue missing location_hint — suspected code paths for investigation (ENC-TSK-805)."
            )

    # ENC-FTR-052: Lesson record validation
    if record_type == "lesson":
        if not ENABLE_LESSON_PRIMITIVE:
            return _error(400, "Lesson records are disabled. Set ENABLE_LESSON_PRIMITIVE=true to enable.")
        observation = str(body.get("observation") or "").strip()
        insight = str(body.get("insight") or "").strip()
        evidence_chain = body.get("evidence_chain")
        analysis_reference = str(body.get("analysis_reference") or "").strip()
        provenance = str(body.get("provenance") or "agent").strip()
        if not observation:
            return _tracker_create_validation_error(
                "Lesson creation requires 'observation' (what was observed in the data). This field is immutable after creation.",
                record_type=record_type,
                missing_required_fields=["observation"],
                governed_rules=["observation is required and immutable after create (ENC-FTR-052)."],
            )
        if not insight:
            return _tracker_create_validation_error(
                "Lesson creation requires 'insight' (what was learned from the observation).",
                record_type=record_type,
                missing_required_fields=["insight"],
                governed_rules=["insight is required on lesson creation."],
            )
        if not isinstance(evidence_chain, list) or len(evidence_chain) == 0:
            return _tracker_create_validation_error(
                "Lesson creation requires 'evidence_chain' (array of tracker record IDs, min 1).",
                record_type=record_type,
                missing_required_fields=["evidence_chain"],
                governed_rules=[
                    "Lesson records require evidence_chain (min 1 entry for 'proposed' status).",
                    f"Gate thresholds by target status: {json.dumps(_LESSON_TRANSITION_GATES, indent=None)}",
                ],
            )
        for i, eid in enumerate(evidence_chain):
            if not isinstance(eid, str) or not eid.strip():
                return _tracker_create_validation_error(
                    f"evidence_chain[{i}] must be a non-empty string (tracker record ID).",
                    record_type=record_type,
                    governed_rules=["Each evidence_chain entry must be a non-empty tracker record ID."],
                )
        _VALID_LESSON_PROVENANCE = ("agent", "human", "mining", "system")
        if provenance not in _VALID_LESSON_PROVENANCE:
            return _tracker_create_validation_error(
                f"Invalid provenance '{provenance}'. Allowed: {list(_VALID_LESSON_PROVENANCE)}",
                record_type=record_type,
                governed_rules=["provenance must be one of: agent, human, mining, system."],
            )
        # ENC-FTR-054: Require and validate pillar_scores for server-side scoring
        parsed_pillar_scores, pillar_err = _validate_pillar_scores(body.get("pillar_scores"), record_type)
        if pillar_err:
            return pillar_err

    # ENC-FTR-058: Plan-specific validation
    plan_objectives_set = []
    plan_attached_documents = []
    plan_related_feature_id = ""
    if record_type == "plan":
        raw_objectives = body.get("objectives_set") or body.get("objectives") or []
        if isinstance(raw_objectives, list):
            for i, obj_id in enumerate(raw_objectives):
                if not isinstance(obj_id, str) or not obj_id.strip():
                    return _tracker_create_validation_error(
                        f"objectives_set[{i}] must be a non-empty string (record ID).",
                        record_type=record_type,
                        governed_rules=["Each objective must be a valid tracker record ID (task/issue/feature)."],
                    )
            plan_objectives_set = [o.strip() for o in raw_objectives if o.strip()]
        raw_docs = body.get("attached_documents") or []
        if isinstance(raw_docs, list):
            plan_attached_documents = [d.strip() for d in raw_docs if isinstance(d, str) and d.strip()]
        plan_related_feature_id = str(body.get("related_feature_id") or "").strip()

    if primary_task:
        if record_type not in ("feature", "issue"):
            return _tracker_create_validation_error(
                f"primary_task is only valid on feature/issue records, not {record_type}.",
                record_type=record_type,
                governed_rules=["primary_task is only accepted for feature and issue records."],
            )
        if "-TSK-" not in primary_task:
            return _tracker_create_validation_error(
                f"primary_task must reference a task ID (contains -TSK-). Got: '{primary_task}'.",
                record_type=record_type,
                governed_rules=["primary_task must reference an existing task ID containing -TSK-."],
            )

    if priority and priority not in _VALID_PRIORITIES:
        return _tracker_create_validation_error(
            f"Invalid priority '{priority}'. Allowed: {list(_VALID_PRIORITIES)}",
            record_type=record_type,
            governed_rules=["priority must be one of the governed enum values."],
        )
    if category and category not in _VALID_CATEGORIES.get(record_type, set()):
        return _tracker_create_validation_error(
            f"Invalid category '{category}' for {record_type}. Allowed: {sorted(_VALID_CATEGORIES.get(record_type, set()))}",
            record_type=record_type,
            governed_rules=["category must match the governed enum set for the record type."],
        )
    # ENC-TSK-C26 / ENC-ISS-175: validate transition_type at create time.
    # Only valid for tasks; reject unknown values with a clear 400 instead of
    # silently dropping (which previously stranded no_code/code_only intent).
    if transition_type:
        if record_type != "task":
            return _tracker_create_validation_error(
                f"transition_type is only valid for task records, not {record_type}.",
                record_type=record_type,
                governed_rules=["transition_type selects a task lifecycle arc and is only meaningful on tasks."],
            )
        if transition_type not in _VALID_TRANSITION_TYPES:
            return _tracker_create_validation_error(
                f"Invalid transition_type '{transition_type}'. Allowed: {list(_VALID_TRANSITION_TYPES)}",
                record_type=record_type,
                governed_rules=["transition_type must be one of the governed enum values."],
            )

    category_warning = ""

    # Resolve project prefix
    prefix = _get_project_prefix(project_id)
    if not prefix:
        return _error(404, f"Project '{project_id}' not found or has no prefix.")

    ddb = _get_ddb()
    now = _now_z()
    note_suffix = _write_source_note_suffix(body)

    # Build the DynamoDB item
    item: Dict[str, Any] = {
        "project_id": _ser_s(project_id),
        "record_type": _ser_s(record_type),
        "title": _ser_s(title),
        "status": _ser_s(status),
        "sync_version": {"N": "1"},
        "created_at": _ser_s(now),
        "updated_at": _ser_s(now),
        "coordination": {"BOOL": bool(coordination)},
        "write_source": _build_write_source(body),
        "history": {"L": [{"M": {
            "timestamp": _ser_s(now),
            "status": _ser_s("created"),
            "description": _ser_s(f"Created via tracker API{note_suffix}: {title}"),
        }}]},
    }
    # ENC-FTR-111 / ENC-TSK-H83: the auto_walk_opt_out circuit breaker exists on
    # task/issue/feature/plan and defaults false. An explicit create-time value
    # (MCP denylist passthrough) is honored and coerced to a real BOOL.
    if record_type in ("task", "issue", "feature", "plan"):
        item["auto_walk_opt_out"] = {"BOOL": _coerce_bool(body.get("auto_walk_opt_out", False))}
    if coordination_request_id:
        item["coordination_request_id"] = _ser_s(coordination_request_id)
    if description:
        item["description"] = _ser_s(description)
    if priority:
        item["priority"] = _ser_s(priority)
    if assigned_to:
        item["assigned_to"] = _ser_s(assigned_to)
    if record_type == "issue":
        if severity:
            item["severity"] = _ser_s(severity)
        if hypothesis:
            item["hypothesis"] = _ser_s(hypothesis)
        if technical_notes:
            item["technical_notes"] = _ser_s(technical_notes)
        if location_hint:
            item["location_hint"] = _ser_s(location_hint)
    if record_type == "feature" and isinstance(success_metrics, list) and success_metrics:
        item["success_metrics"] = {"L": [_ser_s(str(x)) for x in success_metrics if str(x).strip()]}

    # Acceptance criteria
    if acceptance_criteria:
        if record_type in ("feature", "task"):
            # ENC-FTR-048: features and tasks both use structured AC with evidence tracking.
            # ENC-ISS-181 / ENC-TSK-C50: acceptance_criteria has already been normalized
            # above into a list of dicts {description, evidence, evidence_acceptance} by
            # _normalize_acceptance_criteria_value(). Consume the structured form directly
            # instead of stringifying — the previous `_ser_s(ac)` path wrote repr(dict) into
            # the description column whenever callers passed dict-shaped AC entries.
            ac_items = [{"M": {
                "description": _ser_s(ac["description"]),
                "evidence": _ser_s(ac.get("evidence", "") or ""),
                "evidence_acceptance": {"BOOL": bool(ac.get("evidence_acceptance", False))},
            }} for ac in acceptance_criteria]
            item["acceptance_criteria"] = {"L": ac_items}
        else:
            item["acceptance_criteria"] = {"L": [_ser_s(x) for x in acceptance_criteria]}

    # Ontology fields
    if record_type == "feature" and user_story:
        item["user_story"] = _ser_s(user_story)
    if record_type == "issue" and evidence:
        ev_items = []
        for ev in evidence:
            ev_map: Dict[str, Any] = {
                "description": _ser_s(str(ev.get("description", ""))),
                "steps_to_duplicate": {"L": [_ser_s(str(s)) for s in ev.get("steps_to_duplicate", [])]},
            }
            if ev.get("observed_by"):
                ev_map["observed_by"] = _ser_s(str(ev["observed_by"]))
            if ev.get("timestamp"):
                ev_map["timestamp"] = _ser_s(str(ev["timestamp"]))
            ev_items.append({"M": ev_map})
        item["evidence"] = {"L": ev_items}
    if record_type == "task":
        item["active_agent_session"] = {"BOOL": False}
        item["active_agent_session_id"] = _ser_s("")
        item["active_agent_session_parent"] = {"BOOL": False}
        # ENC-TSK-C26 / ENC-ISS-175: persist transition_type at create time so the
        # sealed values (no_code, code_only) can actually take effect.
        if transition_type:
            item["transition_type"] = _ser_s(transition_type)
        # ENC-TSK-S96-0F (ENC-PLN-108 W1.6): authored wave label; omitted when empty.
        if wave:
            item["wave"] = _ser_s(wave)
        # ENC-TSK-F76 / ENC-ISS-289: persist components at create time so agent
        # checkouts don't require a follow-up tracker.set to satisfy the
        # ENC-FTR-041 component-enforcement check at the first advance gate.
        # Accepts list or JSON-stringified list (same coercion as tracker.set
        # via the ENC-ISS-059 pattern).
        raw_components = body.get("components")
        if raw_components is not None:
            if isinstance(raw_components, str):
                try:
                    raw_components = json.loads(raw_components)
                except (TypeError, ValueError):
                    raw_components = [raw_components] if raw_components.strip() else []
            if isinstance(raw_components, list):
                component_ids = [
                    str(c).strip() for c in raw_components if str(c).strip()
                ]
                if component_ids:
                    item["components"] = {
                        "L": [_ser_s(c) for c in component_ids]
                    }
        # ENC-TSK-F41 / DOC-546B896390EA §5: stamp FTR-076 v2 counter defaults.
        # closed_count and checkout_count are server-side only (reserved against
        # caller writes above) and start at 0. They are incremented atomically
        # by the tracker lifecycle handler on state transitions.
        item["closed_count"] = {"N": "0"}
        item["checkout_count"] = {"N": "0"}
    # ENC-FTR-052: Lesson-specific fields
    if record_type == "lesson":
        item["observation"] = _ser_s(observation)
        item["insight"] = _ser_s(insight)
        item["evidence_chain"] = {"L": [_ser_s(eid.strip()) for eid in evidence_chain]}
        item["provenance"] = _ser_s(provenance)
        item["confidence"] = {"N": str(body.get("confidence", 0.5))}
        # ENC-FTR-054: Constitutional scores. ENC-TSK-H47 / B63 Phase 2B: when the Scoring Service
        # is ON, defer the computation to the async SNS-triggered service — store only the validated
        # pillar_scores and mark scoring_status='pending'; the service computes pillar_composite +
        # resonance_score and flips scoring_status -> 'scored'. When OFF (rollback), score inline
        # exactly as before and mark scoring_status='scored' (the lesson is born already scored).
        item["pillar_scores"] = {"M": {k: {"N": str(v)} for k, v in parsed_pillar_scores.items()}}
        if _scoring_service_enabled():
            item["scoring_status"] = {"S": "pending"}
        else:
            pillar_composite = _compute_lesson_pillar_composite(parsed_pillar_scores)
            resonance_score = _compute_resonance_score(parsed_pillar_scores)
            item["resonance_score"] = {"N": str(resonance_score)}
            item["pillar_composite"] = {"N": str(pillar_composite)}
            item["scoring_status"] = {"S": "scored"}
        item["extensions"] = {"L": []}
        item["lesson_version"] = {"N": "1"}
        if analysis_reference:
            item["analysis_reference"] = _ser_s(analysis_reference)
    # ENC-FTR-058: Plan-specific fields
    if record_type == "plan":
        item["objectives_set"] = {"L": [_ser_s(o) for o in plan_objectives_set]}
        item["attached_documents"] = {"L": [_ser_s(d) for d in plan_attached_documents]}
        if plan_related_feature_id:
            item["related_feature_id"] = _ser_s(plan_related_feature_id)
        item["checkout_state"] = _ser_s("")
        item["checked_out_by"] = _ser_s("")
        item["checked_out_at"] = _ser_s("")
    if category:
        item["category"] = _ser_s(category)
    if intent:
        item["intent"] = _ser_s(intent)
    if primary_task and record_type in ("feature", "issue"):
        item["primary_task"] = _ser_s(primary_task)
    if related_str:
        related_ids = [r.strip() for r in related_str.split(",") if r.strip()]
        for field_name, ids in _classify_related_ids(related_ids).items():
            if ids:
                item[field_name] = {"L": [_ser_s(i) for i in ids]}

    # ENC-ISS-132 / ENC-TSK-L06 AC-3: Reject externally-provided record IDs — IDs are
    # generated server-side only. AC-4: every rejection here also feeds the ID Service's
    # per-caller trust-score violation counter (best-effort, fire-and-forget — the 400
    # rejection itself never depends on or is delayed by the notify call).
    for forbidden_field in ("item_id", "record_id", "item_id_provenance"):
        if body.get(forbidden_field):
            _record_id_boundary_violation(body, record_type, forbidden_field)
            return _error(
                400,
                f"Field '{forbidden_field}' must not be provided — record IDs and their provenance "
                f"are generated server-side.",
                code="ID_BOUNDARY_VIOLATION",
            )
    # ENC-TSK-F41 reserved-counter-field guard runs at the top of this handler
    # (before project prefix lookup) so body-level seed attempts fail fast.

    # ENC-TSK-L06 / B63 Phase 2 AC-6: when enable_id_service_extraction is ON, the standalone
    # ID Service is the SOLE authority for record-ID allocation, the idempotency-key contract,
    # and HMAC provenance signing. FAIL-CLOSED — an invoke failure rejects the create; the
    # inline counter-based allocation below runs only as the flag-OFF rollback path.
    item_id_provenance: str = ""
    fixed_id = ""
    if _id_service_enabled():
        ws = _normalize_write_source(body)
        _id_verdict = _invoke_id_service({
            "action": "allocate",
            "project_id": project_id,
            "prefix": prefix,
            "record_type": record_type,
            "idempotency_key": idempotency_key,
            "is_child": is_child,
            "parent_task_id": parent_task_id,
            "created_at": now,
            "caller_identity": ws.get("provider") or "",
        })
        if _id_verdict is None:
            return _error(
                503,
                "ID Service unavailable; create rejected (fail-closed, ENC-TSK-L06). "
                "Retry shortly, or disable the enable_id_service_extraction flag to fall "
                "back to inline allocation.",
                code="ID_SERVICE_UNAVAILABLE",
                retryable=True,
            )
        if not _id_verdict.get("allow"):
            _id_err = _id_verdict.get("error") or {}
            return _error(
                int(_id_err.get("status", 400) or 400),
                _id_err.get("message", "ID Service rejected the allocation."),
                code=_id_err.get("code", "INVALID_INPUT"),
            )
        fixed_id = _id_verdict["record_id"]
        item_id_provenance = _id_verdict.get("item_id_provenance", "")
        if is_child and parent_task_id:
            item["parent"] = _ser_s(parent_task_id.upper())
        if item_id_provenance:
            item["item_id_provenance"] = _ser_s(item_id_provenance)
    # ENC-TSK-S28-0D: record + audit item + counter (+ idempotency marker) commit in ONE
    # TransactWriteItems, so a failure leaves no record, no audit item and no consumed counter.
    # The ID-Service path (flag ON) has no inline counter: record + audit (+ marker) only.
    def _s28_receipt_for(nid: str) -> Dict[str, Any]:
        rec: Dict[str, Any] = {"success": True, "record_id": nid, "created_at": now}
        if wave:  # ENC-TSK-S96-0F: echo the stored (trimmed) label; absent when none was set
            rec["wave"] = wave
        if category_warning:
            rec["warning"] = category_warning
        if record_type == "issue" and location_context_warnings:
            rec["location_context_warnings"] = location_context_warnings
        return rec

    try:
        _s28_provider = str(_normalize_write_source(body).get("provider") or "")
    except Exception:  # noqa: BLE001
        _s28_provider = ""
    _stamp_version_seq_on_create_item(item)
    try:
        new_id, sk, _s28_receipt = _s28_create_commit(
            project_id, record_type, item, _s28_receipt_for,
            prefix=prefix, is_child=is_child, parent_upper=parent_task_id.upper() if parent_task_id else "",
            fixed_id=fixed_id, idem_key=_s28_key_val, provider=_s28_provider,
        )
    except _IdemReplay as rep:
        return _s28_replay_response(rep.receipt)
    except _CreateIdExhausted:
        return _error(500, f"Failed to allocate unique record ID after {_TRACKER_CREATE_MAX_ATTEMPTS} attempts.")
    except ValueError as ve:
        # Sub-task capacity exhausted
        logger.error("create failed (capacity): %s", ve)
        return _error(400, str(ve))
    except Exception as exc:  # noqa: BLE001 - includes WRITE_FAULT_INJECT and cancelled transactions
        logger.error("create failed (atomic commit): %s", exc)
        return _error(500, "Database write failed.")

    # ENC-TSK-H47 / B63 Phase 2B: a lesson written with scoring_status='pending' (flag ON) needs the
    # async Scoring Service kicked off. Publish AFTER the write succeeds (the lesson is the source of
    # truth) and best-effort — a failed publish leaves the lesson scoring_status='pending' for a
    # re-drive, never a failed create. No-op when the flag is OFF (inline scoring already ran).
    if record_type == "lesson" and _scoring_service_enabled():
        _publish_lesson_scoring_request(project_id, sk, new_id, parsed_pillar_scores)

    # ENC-FTR-056: Update parent record's subtask_ids list
    if is_child and parent_task_id:
        try:
            parent_upper = parent_task_id.upper()
            parent_parts = parent_upper.split("-")
            parent_root = "-".join(parent_parts[:3])
            parent_type_seg = parent_parts[1] if len(parent_parts) >= 2 else "TSK"
            parent_type = _ID_SEGMENT_TO_TYPE.get(parent_type_seg, "task")
            parent_sk = f"{parent_type}#{parent_upper}"
            mirror_expr, mirror_vals = _mirror_version_seq_parts()
            ddb.update_item(
                TableName=DYNAMODB_TABLE,
                Key={
                    "project_id": _ser_s(project_id),
                    "record_id": _ser_s(parent_sk),
                },
                UpdateExpression=(
                    "SET subtask_ids = list_append(if_not_exists(subtask_ids, :empty_list), :new_child), "
                    "updated_at = :now" + mirror_expr
                ),
                ExpressionAttributeValues={
                    **mirror_vals,
                    ":empty_list": {"L": []},
                    ":new_child": {"L": [_ser_s(new_id)]},
                    ":now": _ser_s(_now_z()),
                },
            )
        except Exception as exc:
            logger.warning("Failed to update parent subtask_ids for %s: %s", parent_task_id, exc)

    # Best-effort bidirectional relationships
    bidi_warnings = []
    if related_str:
        related_ids = [r.strip() for r in related_str.split(",") if r.strip()]
        inverse_field = f"related_{record_type}_ids"
        for target_id in related_ids:
            try:
                target_id_upper = target_id.upper()
                target_parts = target_id_upper.split("-")
                if len(target_parts) < 3 or len(target_parts) > 4:
                    continue
                target_type_seg = target_parts[1]
                target_type = _ID_SEGMENT_TO_TYPE.get(target_type_seg)
                if not target_type:
                    continue
                # We need target's project_id — try looking it up from the prefix
                target_prefix_map = _get_prefix_map_cached()
                target_project = target_prefix_map.get(target_parts[0])
                if not target_project:
                    continue
                target_key = _build_key(target_project, target_type, target_id_upper)
                mirror_expr, mirror_vals = _mirror_version_seq_parts()
                ddb.update_item(
                    TableName=DYNAMODB_TABLE, Key=target_key,
                    UpdateExpression="SET #rel = list_append(if_not_exists(#rel, :empty), :new_id)" + mirror_expr,
                    ExpressionAttributeNames={"#rel": inverse_field},
                    ExpressionAttributeValues={
                        **mirror_vals,
                        ":new_id": {"L": [_ser_s(new_id)]},
                        ":empty": {"L": []},
                    },
                    ConditionExpression="attribute_exists(record_id)",
                )
            except Exception as exc:
                bidi_warnings.append(f"Could not add inverse relationship on {target_id}: {exc}")

    # ENC-TSK-S28-0D: the first response IS the committed receipt (the marker stores exactly this
    # body); best-effort bidi warnings, which run after the commit, are the only additive field.
    result: Dict[str, Any] = json.loads(_s28_receipt)
    if bidi_warnings:
        result["bidi_warnings"] = bidi_warnings
    return _response(201, result)


# Prefix map cache for bidirectional relationships
_prefix_map_cache: Optional[Dict[str, str]] = None
_prefix_map_cache_at: float = 0.0
# ENC-TSK-Q10 / ENC-ISS-791: alias prefix -> project_id, filled by the same scan.
# Kept separate so the mint map returned by _get_prefix_map_cached() is unchanged
# for its existing callers; a mint prefix always wins over an alias (ENC-TSK-O47).
_alias_prefix_map_cache: Dict[str, str] = {}


def _get_prefix_map_cached() -> Dict[str, str]:
    global _prefix_map_cache, _prefix_map_cache_at, _alias_prefix_map_cache
    now = time.time()
    if _prefix_map_cache is not None and (now - _prefix_map_cache_at) < 300.0:
        return _prefix_map_cache
    try:
        ddb = _get_ddb()
        # "#pfx" aliases the attribute name defensively (parity with
        # coordination_api/project_utils.py); the scan is paginated so a
        # project past the first page can never be silently unresolvable.
        scan_kwargs = {
            "TableName": PROJECTS_TABLE,
            "ProjectionExpression": "project_id, #pfx, alias_prefixes",
            "ExpressionAttributeNames": {"#pfx": "prefix"},
        }
        resp = ddb.scan(**scan_kwargs)
        items = list(resp.get("Items", []))
        while resp.get("LastEvaluatedKey"):
            resp = ddb.scan(ExclusiveStartKey=resp["LastEvaluatedKey"], **scan_kwargs)
            items.extend(resp.get("Items", []))
        mapping = {}
        aliases: Dict[str, str] = {}
        for item in items:
            pid = item.get("project_id", {}).get("S", "")
            pfx = item.get("prefix", {}).get("S", "")
            if pid and pfx:
                mapping[pfx.upper()] = pid
            if not pid:
                continue
            raw_aliases = item.get("alias_prefixes", {})
            # Tolerate either DynamoDB shape: a List of strings or a String Set.
            alias_values = [a.get("S", "") for a in raw_aliases.get("L", [])] + list(raw_aliases.get("SS", []))
            for raw_alias in alias_values:
                alias = str(raw_alias or "").strip().upper()
                if alias and alias not in aliases:
                    aliases[alias] = pid
        for collided in [a for a in aliases if a in mapping]:
            if aliases[collided] != mapping[collided]:
                logger.warning(
                    "[PREFIX-COLLISION] alias %s (%s) shadowed by mint prefix of %s",
                    collided, aliases[collided], mapping[collided],
                )
            aliases.pop(collided, None)
        _prefix_map_cache = mapping
        _alias_prefix_map_cache = aliases
        _prefix_map_cache_at = now
        return mapping
    except Exception:
        return _prefix_map_cache or {}


_RECORD_ID_PREFIX_RE = re.compile(r"^([A-Za-z]{2,8})-")


def _resolve_project_for_record_id(record_id: str) -> Optional[str]:
    """ENC-TSK-Q10 / ENC-ISS-791: derive the owning project_id from a record id's
    leading prefix using the projects table -- mint prefix first, then
    alias_prefixes (a mint prefix always wins). One forced re-scan on a miss so a
    project registered after the cache was filled still resolves (parity with
    server.py's _resolve_prefix, ENC-ISS-123). Returns None for an unknown
    prefix; callers answer 404, never guess.
    """
    global _prefix_map_cache_at
    match = _RECORD_ID_PREFIX_RE.match(str(record_id or "").strip())
    if not match:
        return None
    prefix = match.group(1).upper()
    for attempt in (0, 1):
        mint = _get_prefix_map_cached()
        if prefix in mint:
            return mint[prefix]
        if prefix in _alias_prefix_map_cache:
            return _alias_prefix_map_cache[prefix]
        if attempt == 0:
            _prefix_map_cache_at = 0.0  # force exactly one refresh
    return None


def _plan_objective_status(obj_id: str, plan_project_id: str) -> str:
    """ENC-ISS-887: status of one objective for the ENC-ISS-155 plan completion gate.

    A plan may hold objectives from other projects (ENC-PLN-102 holds DVP-TSK-*), so
    the owning project comes from the id prefix; the plan's own project is the
    fallback only for an unknown prefix. Returns the lower-cased status,
    "NOT_FOUND", or "CHECK_FAILED".
    """
    try:
        obj_prefix = obj_id.split("-")[1].upper() if "-" in obj_id else "TSK"
        type_prefix_map = {"TSK": "task", "ISS": "issue", "FTR": "feature", "LSN": "lesson", "PLN": "plan"}
        obj_type = type_prefix_map.get(obj_prefix, "task")
        obj_project = _resolve_project_for_record_id(obj_id) or plan_project_id
        obj_key = {"project_id": {"S": obj_project}, "record_id": {"S": f"{obj_type}#{obj_id}"}}
        obj_item = _get_ddb().get_item(TableName=DYNAMODB_TABLE, Key=obj_key, ConsistentRead=True).get("Item")
        if not obj_item:
            return "NOT_FOUND"
        return (obj_item.get("status", {}).get("S", "") or "").strip().lower()
    except Exception as exc:
        logger.warning("Failed to check objective %s status: %s", obj_id, exc)
        return "CHECK_FAILED"


# ---------------------------------------------------------------------------
# Lifecycle governance helpers (ENC-FTR-022)
# ---------------------------------------------------------------------------


def _validate_commit_via_github(owner: str, repo: str, sha: str) -> Tuple[bool, str]:
    """Call github_integration Lambda's /commits/validate endpoint."""
    if not GITHUB_INTEGRATION_API_BASE:
        logger.warning("GITHUB_INTEGRATION_API_BASE not set; skipping commit validation")
        return True, "validation_skipped"
    url = (
        f"{GITHUB_INTEGRATION_API_BASE}/commits/validate"
        f"?owner={urllib.parse.quote(owner)}"
        f"&repo={urllib.parse.quote(repo)}"
        f"&sha={urllib.parse.quote(sha)}"
    )
    req = urllib.request.Request(url, method="GET", headers={
        "X-Coordination-Internal-Key": COORDINATION_INTERNAL_API_KEY,
    })
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read())
            if data.get("valid"):
                return True, data.get("message", "")
            return False, data.get("reason", "commit_not_found")
    except Exception as exc:
        logger.error("Commit validation call failed: %s", exc)
        return False, f"validation_service_error: {exc}"


def _query_all_project_tasks(project_id: str) -> List[Dict]:
    """Query all task records for a project. Returns deserialized items."""
    ddb = _get_ddb()
    items: List[Dict] = []
    kwargs = {
        "TableName": DYNAMODB_TABLE,
        "KeyConditionExpression": "project_id = :pid AND begins_with(record_id, :prefix)",
        "ExpressionAttributeValues": {
            ":pid": {"S": project_id},
            ":prefix": {"S": "task#"},
        },
        "ProjectionExpression": "record_id, item_id, #s, parent",
        "ExpressionAttributeNames": {"#s": "status"},
    }
    while True:
        resp = ddb.query(**kwargs)
        for raw in resp.get("Items", []):
            items.append(_deser_item(raw))
        if "LastEvaluatedKey" not in resp:
            break
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]
    return items


# ENC-TSK-726: Required fields on a GitHub Actions Jobs API response object.
# Source: GET /repos/{owner}/{repo}/actions/jobs/{job_id}
_DEPLOY_EVIDENCE_REQUIRED_FIELDS = (
    "id", "name", "run_id", "head_sha", "status", "conclusion", "started_at", "completed_at"
)


def _is_valid_iso8601(value: str) -> bool:
    """Return True if value is a valid ISO 8601 datetime string (e.g. 2026-03-01T18:21:57Z).

    Accepts both trailing-Z and offset forms (+00:00).  Matches the tracker
    timestamp convention used for updated_at / created_at fields.
    Requires the 'T' date/time separator — date-only strings (e.g. 2026-03-01) are rejected.
    """
    if not value or "T" not in value:
        return False
    try:
        dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True
    except (ValueError, AttributeError):
        return False


def _validate_deploy_evidence(deploy_evidence) -> Optional[str]:
    """Validate deploy_evidence is a structured GitHub Actions Jobs API payload.

    Source API: GET /repos/{owner}/{repo}/actions/jobs/{job_id}
    Required fields: id, name, run_id, head_sha, status, conclusion, started_at, completed_at
    Value assertions:
      - status  must equal "completed"
      - conclusion must equal "success"
    Datetime fields (started_at, completed_at) must be valid ISO 8601 strings.

    Returns None if valid, or an error string describing the first violation.
    """
    if not deploy_evidence:
        return (
            "Cannot transition to 'deploy-success': transition_evidence.deploy_evidence required. "
            "Must be a GitHub Actions Jobs API response object "
            "(GET /repos/{owner}/{repo}/actions/jobs/{job_id})."
        )
    if not isinstance(deploy_evidence, dict):
        return (
            "Cannot transition to 'deploy-success': transition_evidence.deploy_evidence must be "
            "a structured object (GitHub Actions Jobs API response), not a plain string. "
            f"Required fields: {', '.join(_DEPLOY_EVIDENCE_REQUIRED_FIELDS)}."
        )
    missing = [
        f for f in _DEPLOY_EVIDENCE_REQUIRED_FIELDS
        if f not in deploy_evidence
        or deploy_evidence[f] is None
        or str(deploy_evidence[f]).strip() == ""
    ]
    if missing:
        return (
            f"Cannot transition to 'deploy-success': deploy_evidence missing required "
            f"GitHub Actions Jobs API field(s): {', '.join(missing)}. "
            "Source: GET /repos/{owner}/{repo}/actions/jobs/{job_id}."
        )
    head_sha = str(deploy_evidence.get("head_sha", "")).strip()
    if not re.match(r"^[0-9a-f]{40}$", head_sha.lower()):
        return (
            "Cannot transition to 'deploy-success': deploy_evidence.head_sha must be "
            f"a 40-character hex SHA. Got: '{deploy_evidence.get('head_sha')}'."
        )
    status_val = str(deploy_evidence.get("status", "")).strip().lower()
    if status_val != "completed":
        return (
            f"Cannot transition to 'deploy-success': deploy_evidence.status must be 'completed'. "
            f"Got: '{deploy_evidence.get('status')}'. "
            "Job must have reached a terminal completed state before evidence is accepted."
        )
    conclusion_val = str(deploy_evidence.get("conclusion", "")).strip().lower()
    if conclusion_val != "success":
        return (
            f"Cannot transition to 'deploy-success': deploy_evidence.conclusion must be 'success'. "
            f"Got: '{deploy_evidence.get('conclusion')}'. "
            "Only GitHub Actions jobs with conclusion=success qualify as deploy evidence."
        )
    for dt_field in ("started_at", "completed_at"):
        val = str(deploy_evidence.get(dt_field, "")).strip()
        if not _is_valid_iso8601(val):
            return (
                f"Cannot transition to 'deploy-success': deploy_evidence.{dt_field} must be "
                f"a valid ISO 8601 datetime (e.g. 2026-03-01T18:21:57Z). Got: '{val}'."
            )
    return None


def _validate_web_deploy_evidence(web_deploy_evidence) -> Optional[str]:
    """Validate web_deploy_evidence for static/CloudFront deployments (ENC-ISS-144).

    Required fields: url (HTTPS), http_status (200), checked_at (ISO 8601).
    Returns None if valid, or an error string describing the first violation.
    """
    if not web_deploy_evidence:
        return (
            "Cannot transition to 'deploy-success': transition_evidence.web_deploy_evidence required "
            "for web_deploy tasks. Must contain {url, http_status, checked_at}."
        )
    if not isinstance(web_deploy_evidence, dict):
        return (
            "Cannot transition to 'deploy-success': transition_evidence.web_deploy_evidence must be "
            "a structured object with url, http_status, checked_at."
        )
    url = str(web_deploy_evidence.get("url", "")).strip()
    if not url.startswith("https://"):
        return (
            f"Cannot transition to 'deploy-success': web_deploy_evidence.url must start with "
            f"'https://'. Got: '{url}'."
        )
    http_status = web_deploy_evidence.get("http_status")
    try:
        http_status_int = int(http_status)
    except (TypeError, ValueError):
        http_status_int = -1
    if http_status_int != 200:
        return (
            f"Cannot transition to 'deploy-success': web_deploy_evidence.http_status must be 200. "
            f"Got: '{http_status}'."
        )
    checked_at = str(web_deploy_evidence.get("checked_at", "")).strip()
    if not _is_valid_iso8601(checked_at):
        return (
            f"Cannot transition to 'deploy-success': web_deploy_evidence.checked_at must be "
            f"a valid ISO 8601 datetime with T separator. Got: '{checked_at}'."
        )
    return None


def _validate_lambda_deploy_evidence(lambda_deploy_evidence) -> Optional[str]:
    """Validate lambda_deploy_evidence for Lambda function deployments (ENC-FTR-059, ENC-ISS-162).

    Accepts two shapes:
    1. Simplified 4-field schema (governance.dictionary): {function_name, version, updated_at, status}
       - status must be 'Success'
       - updated_at must be ISO 8601 with 'T' separator
    2. Full AWS GetFunctionConfiguration response: {FunctionArn, FunctionName, Version, ...}
       - State must be 'Active', LastUpdateStatus must be 'Successful'

    Shape is auto-detected by presence of 'function_name' (simplified) vs 'FunctionArn' (full AWS).
    Returns None if valid, or an error string describing the first violation.
    """
    if not lambda_deploy_evidence:
        return (
            "Cannot transition to 'deploy-success': "
            "transition_evidence.lambda_deploy_evidence required for lambda_deploy tasks. "
            "Accepts simplified {function_name, version, updated_at, status} or full AWS GetFunctionConfiguration."
        )
    if not isinstance(lambda_deploy_evidence, dict):
        return (
            "Cannot transition to 'deploy-success': "
            "transition_evidence.lambda_deploy_evidence must be a structured object."
        )

    # ENC-ISS-162: Auto-detect schema shape — simplified (lowercase) vs full AWS (PascalCase)
    if lambda_deploy_evidence.get("function_name") or not lambda_deploy_evidence.get("FunctionArn"):
        # Simplified 4-field schema: {function_name, version, updated_at, status}
        return _validate_lambda_deploy_evidence_simplified(lambda_deploy_evidence)

    # Full AWS GetFunctionConfiguration shape
    return _validate_lambda_deploy_evidence_full(lambda_deploy_evidence)


def _validate_lambda_deploy_evidence_simplified(evidence: dict) -> Optional[str]:
    """Validate simplified lambda_deploy_evidence: {function_name, version, updated_at, status}."""
    function_name = (evidence.get("function_name") or "").strip()
    if not function_name:
        return "lambda_deploy_evidence.function_name is required"

    version = (evidence.get("version") or "").strip()
    if not version:
        return "lambda_deploy_evidence.version is required"

    updated_at = (evidence.get("updated_at") or "").strip()
    if not updated_at:
        return "lambda_deploy_evidence.updated_at is required"
    if "T" not in updated_at:
        return (
            f"lambda_deploy_evidence.updated_at must be ISO 8601 with 'T' separator, "
            f"got: '{updated_at}'"
        )
    try:
        dt.datetime.fromisoformat(updated_at.replace("Z", "+00:00"))
    except ValueError as exc:
        return f"lambda_deploy_evidence.updated_at is not a valid ISO 8601 timestamp: {exc}"

    status = (evidence.get("status") or "").strip()
    if not status:
        return "lambda_deploy_evidence.status is required"
    if status != "Success":
        return f"lambda_deploy_evidence.status must be 'Success', got: '{status}'"

    return None


def _validate_lambda_deploy_evidence_full(evidence: dict) -> Optional[str]:
    """Validate full AWS GetFunctionConfiguration lambda_deploy_evidence."""
    required = (
        "FunctionArn", "FunctionName", "Version", "CodeSha256", "CodeSize",
        "ConfigSha256", "LastModified", "RevisionId", "State", "LastUpdateStatus",
    )
    missing = [f for f in required if not evidence.get(f)]
    if missing:
        return (
            f"Cannot transition to 'deploy-success': lambda_deploy_evidence missing "
            f"required field(s): {', '.join(missing)}. "
            "Source: AWS Lambda GetFunctionConfiguration after UpdateFunctionCode with Publish=true."
        )
    state = str(evidence.get("State", "")).strip()
    if state != "Active":
        return (
            f"Cannot transition to 'deploy-success': lambda_deploy_evidence.State must be "
            f"'Active'. Got: '{state}'. Poll until Active before submitting evidence."
        )
    update_status = str(evidence.get("LastUpdateStatus", "")).strip()
    if update_status != "Successful":
        return (
            f"Cannot transition to 'deploy-success': lambda_deploy_evidence.LastUpdateStatus "
            f"must be 'Successful'. Got: '{update_status}'."
        )
    return None


# ENC-FTR-059: Matrix-driven deploy-success validator registry for tracker mutation.
# Maps transition_type → (evidence_key, validator_fn, format_description).
_DEPLOY_SUCCESS_VALIDATORS: Dict[str, tuple] = {
    "github_pr_deploy": (
        "deploy_evidence",
        _validate_deploy_evidence,
        "transition_evidence.deploy_evidence with id, name, run_id, head_sha, status, conclusion, started_at, completed_at",
    ),
    "lambda_deploy": (
        "lambda_deploy_evidence",
        _validate_lambda_deploy_evidence,
        "transition_evidence.lambda_deploy_evidence: simplified {function_name, version, updated_at, status=Success} or full AWS {FunctionArn, FunctionName, Version, State=Active, LastUpdateStatus=Successful}",
    ),
    "web_deploy": (
        "web_deploy_evidence",
        _validate_web_deploy_evidence,
        "transition_evidence.web_deploy_evidence with url, http_status, checked_at",
    ),
}


def _validate_feature_production_gate(project_id: str, feature_data: Dict) -> Optional[Dict]:
    """Enforce: feature -> production requires >=1 child task, all deploy-success/closed recursively."""
    primary = (feature_data.get("primary_task") or "").strip()
    related = feature_data.get("related_task_ids") or []
    root_ids: set = set()
    if primary:
        root_ids.add(primary)
    for r in related:
        rid = r.strip() if isinstance(r, str) else ""
        if rid:
            root_ids.add(rid)

    if not root_ids:
        return _error(400,
            "Cannot transition to 'production': feature has no child tasks. "
            "Set primary_task or related_task_ids first.")

    all_tasks = _query_all_project_tasks(project_id)
    task_map = {t.get("item_id", ""): t for t in all_tasks}

    # Build parent -> children graph
    parent_children: Dict[str, List[str]] = {}
    for t in all_tasks:
        p = (t.get("parent") or "").strip()
        if p:
            parent_children.setdefault(p, []).append(t.get("item_id", ""))

    # BFS: expand root_ids through parent->child relationships
    visited: set = set()
    queue = list(root_ids)
    while queue:
        tid = queue.pop(0)
        if tid in visited:
            continue
        visited.add(tid)
        for child_id in parent_children.get(tid, []):
            queue.append(child_id)

    # Check all visited tasks are deployed or closed
    not_ready = []
    for tid in sorted(visited):
        task = task_map.get(tid)
        if not task:
            not_ready.append(f"{tid} (not_found)")
            continue
        status = (task.get("status") or "unknown").strip().lower()
        if status not in ("deploy-success", "closed"):
            not_ready.append(f"{tid} ({status})")

    if not_ready:
        return _error(400,
            f"Cannot transition to 'production': "
            f"{len(not_ready)} task(s) not deploy-success/closed:\n"
            + "\n".join(not_ready[:20]))
    return None


def _normalize_acceptance_criterion(entry: Any, index: int) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Normalize one acceptance criterion to governed map form (features and tasks)."""
    if isinstance(entry, dict):
        description = str(entry.get("description") or "").strip()
        if not description:
            return None, (
                f"acceptance_criteria[{index}] requires a non-empty 'description' field."
            )
        evidence = str(entry.get("evidence") or "")
        evidence_acceptance = bool(entry.get("evidence_acceptance", False))
        return {
            "description": description,
            "evidence": evidence,
            "evidence_acceptance": evidence_acceptance,
        }, None

    description = str(entry).strip()
    if not description:
        return None, (
            f"acceptance_criteria[{index}] must be a non-empty string or object."
        )
    return {
        "description": description,
        "evidence": "",
        "evidence_acceptance": False,
    }, None


def _set_cannot_accept_refusal(project_id: str, record_type: str, record_id: str,
                               criteria: List[Any]) -> Optional[Dict]:
    """ENC-TSK-U76: rewriting the list never accepts a criterion; tracker.set_acceptance_evidence does.

    The whole list is re-sent on every edit, so a criterion already accepted on the record, with the same
    description and evidence, passes through unchanged.
    """
    accepted = [(i, c) for i, c in enumerate(criteria) if isinstance(c, dict) and c.get("evidence_acceptance")]
    if not accepted:
        return None
    try:
        record = _get_record_full(project_id, record_type, record_id)
    except Exception as exc:  # noqa: BLE001 - what is accepted cannot be told, so nothing is written
        logger.warning("acceptance_criteria: record unreadable for %s: %s", record_id, type(exc).__name__)
        return _error(503, f"{record_id} could not be read, so nothing was written; retry.",
                      code="RECORD_UNREADABLE", retryable=True)
    if record is None:
        return None  # the write that follows answers 404
    held = [
        (str(c.get("description") or "").strip(), str(c.get("evidence") or ""))
        for c in record.get("acceptance_criteria") or []
        if isinstance(c, dict) and c.get("evidence_acceptance")
    ]
    new = []
    for index, criterion in accepted:
        pair = (criterion["description"], criterion["evidence"])
        if pair in held:
            held.remove(pair)
        else:
            new.append(index)
    if not new:
        return None
    return _tracker_field_validation_error(
        f"tracker.set cannot set evidence_acceptance to true (acceptance_criteria {new}). Send those with "
        "evidence_acceptance false and accept each with tracker.set_acceptance_evidence. A criterion already "
        "accepted stays accepted only with its description and evidence unchanged.",
        field="acceptance_criteria",
        record_id=record_id,
        record_type=record_type,
        expected_type="array",
        expected_format="criteria whose evidence_acceptance is true only where the record already has it",
    )


def _normalize_acceptance_criteria_value(record_type: str, raw_value: Any) -> Tuple[Optional[List[Any]], Optional[str]]:
    """Normalize PATCH acceptance_criteria payloads, including JSON-stringified arrays."""
    parsed_value = raw_value

    if isinstance(raw_value, str):
        stripped = raw_value.strip()
        if not stripped:
            return None, "acceptance_criteria must not be empty."
        if stripped[0] in "[{":
            try:
                parsed_value = json.loads(stripped)
            except json.JSONDecodeError:
                parsed_value = stripped
        else:
            parsed_value = stripped

    if isinstance(parsed_value, dict):
        parsed_list: List[Any] = [parsed_value]
    elif isinstance(parsed_value, list):
        parsed_list = parsed_value
    else:
        parsed_list = [parsed_value]

    if record_type in ("feature", "task"):
        # ENC-FTR-048: features and tasks both use structured acceptance criteria.
        # Pre-filter empty string entries for backward compatibility (tasks previously
        # silently dropped empties; features reject them — preserve both behaviors).
        normalized_criteria: List[Dict[str, Any]] = []
        for idx, entry in enumerate(parsed_list):
            # Skip empty strings silently (backward compat with old task string-list path)
            if isinstance(entry, str) and not entry.strip():
                continue
            normalized, error = _normalize_acceptance_criterion(entry, idx)
            if error:
                return None, error
            normalized_criteria.append(normalized)
        if not normalized_criteria:
            return None, f"{record_type.capitalize()} acceptance_criteria requires at least one criterion."
        return normalized_criteria, None

    normalized_list = [str(x).strip() for x in parsed_list if str(x).strip()]
    if not normalized_list:
        return None, "acceptance_criteria requires at least one non-empty criterion."
    return normalized_list, None


def _normalize_evidence_value(raw_value: Any) -> Tuple[Optional[List[Any]], Optional[str]]:
    """Normalize PATCH evidence payloads, including JSON-stringified arrays.

    ENC-TSK-783 / ENC-ISS-099: Evidence written via tracker_set (MCP) may arrive as a
    JSON string instead of a parsed list, which would be stored as DynamoDB {"S": ...}
    and later crash the PWA with 'evidence.map is not a function'.
    This function coerces string payloads to the proper List type and validates structure.
    """
    parsed_value = raw_value

    if isinstance(raw_value, str):
        stripped = raw_value.strip()
        if not stripped:
            return None, "evidence must not be empty."
        if stripped[0] in "[{":
            try:
                parsed_value = json.loads(stripped)
            except json.JSONDecodeError as exc:
                return None, f"evidence string is not valid JSON: {exc}"
        else:
            return None, "evidence must be a JSON array of evidence objects."

    if isinstance(parsed_value, dict):
        parsed_list: List[Any] = [parsed_value]
    elif isinstance(parsed_value, list):
        parsed_list = parsed_value
    else:
        return None, "evidence must be a list of evidence objects."

    if not parsed_list:
        return None, "evidence requires at least one entry."

    for i, ev in enumerate(parsed_list):
        if not isinstance(ev, dict):
            return None, f"evidence[{i}] must be an object."
        if not ev.get("description", "").strip():
            return None, f"evidence[{i}].description is required."
        steps = ev.get("steps_to_duplicate")
        if not isinstance(steps, list) or len(steps) == 0:
            return None, f"evidence[{i}].steps_to_duplicate requires at least one step."

    return parsed_list, None


def _apply_reverse_relation_edges(
    project_id: str,
    record_type: str,
    record_id: str,
    field: str,
    old_ids: Optional[List[str]],
    new_ids: Optional[List[str]],
) -> None:
    """ENC-TSK-L07 (B63 AC-7 / B65 AC-5/AC-7): mirror newly-added related_*_ids
    onto each target's reverse field so cross-references are bidirectional.

    Reverse field on the target is always related_{source_record_type}_ids —
    symmetric to how the source stores related_{target_record_type}_ids.
    Each target write is an independently atomic conditional append
    (contains-check as the DynamoDB ConditionExpression); a target that
    already carries the back-reference is a silent no-op (idempotent), and a
    missing/unknown target is skipped without failing the primary write,
    which has already committed by the time this runs.
    """
    old_set = set(old_ids or [])
    added = [rid.strip().upper() for rid in (new_ids or []) if rid and rid.strip().upper() not in old_set]
    if not added:
        return
    reverse_field = f"related_{record_type}_ids"
    if reverse_field not in _RELATION_ID_FIELDS:
        return
    ddb = _get_ddb()
    now = _now_z()
    for target_id in added:
        target_type = _record_type_from_id(target_id)
        if target_type not in _TYPE_SEG_TO_SK_PREFIX:
            continue
        try:
            target_key = _build_key(project_id, target_type, target_id)
            mirror_expr, mirror_vals = _mirror_version_seq_parts()
            ddb.update_item(
                TableName=DYNAMODB_TABLE,
                Key=target_key,
                UpdateExpression=(
                    "SET #rf = list_append(if_not_exists(#rf, :empty), :new), updated_at = :now" + mirror_expr
                ),
                ConditionExpression="attribute_not_exists(#rf) OR NOT contains(#rf, :rid)",
                ExpressionAttributeNames={"#rf": reverse_field},
                ExpressionAttributeValues={
                    **mirror_vals,
                    ":empty": {"L": []},
                    ":new": {"L": [_ser_s(record_id.strip().upper())]},
                    ":rid": _ser_s(record_id.strip().upper()),
                    ":now": _ser_s(now),
                },
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                continue  # target already carries the back-reference — idempotent no-op
            logger.warning(
                "[ENC-TSK-L07] reverse edge write failed %s.%s -> %s: %s",
                record_id, reverse_field, target_id, exc,
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "[ENC-TSK-L07] reverse edge write failed %s.%s -> %s: %s",
                record_id, reverse_field, target_id, exc,
            )


def _normalize_related_ids_value(raw_value: Any) -> Tuple[Optional[List[str]], Optional[str]]:
    """Normalize PATCH related_*_ids payloads, including JSON-stringified arrays.

    ENC-ISS-059: related_task_ids / related_issue_ids / related_feature_ids written
    via tracker_set (MCP) may arrive as a JSON string (e.g. '["ENC-TSK-100"]') instead
    of a parsed list, which would be stored as DynamoDB {"S": ...} instead of {"L": [...]}.
    This function coerces string payloads to the proper List[str] type.
    """
    parsed_value = raw_value

    if isinstance(raw_value, str):
        stripped = raw_value.strip()
        if not stripped:
            return [], None
        if stripped[0] == "[":
            try:
                parsed_value = json.loads(stripped)
            except json.JSONDecodeError as exc:
                return None, f"related_*_ids string is not valid JSON: {exc}"
        else:
            # Single bare ID string — wrap in a list
            parsed_value = [stripped]

    if isinstance(parsed_value, list):
        normalized = [str(x).strip() for x in parsed_value if str(x).strip()]
        return normalized, None

    return None, "related_*_ids must be a list of record ID strings."


def _apply_user_initiated_advance(
    project_id: str,
    record_type: str,
    record_id: str,
    body: Dict,
    item_data: Dict,
    claims: Optional[Dict],
) -> Dict:
    """Apply a user-initiated status advance (ENC-ISS-092).

    Cognito-only: rejected with HTTP 403 if called with an internal API key.
    Borrow-and-restore: temporarily takes checkout ownership as the Cognito username,
    applies the status change, then restores the prior agent checkout (or releases if
    the task was not previously checked out; always releases on close).
    """
    # Auth check: a person only — the internal API key and the agents' own Cognito user are rejected
    if not _is_person(claims):
        return _error(
            403,
            "user_initiated transitions require Cognito authentication of a person. This path is reserved for "
            "UI use and cannot be accessed via internal API keys or with the sign-in made for agents.",
        )

    # Extract Cognito username for audit trail
    cognito_user = (
        claims.get("cognito:username")
        or claims.get("sub")
        or "unknown_user"
    )

    # Require non-empty user_note (documents why the human overrode the lifecycle)
    transition_evidence = body.get("transition_evidence") or {}
    user_note = (transition_evidence.get("user_note") or "").strip()
    if not user_note:
        return _error(400, "transition_evidence.user_note is required for user_initiated transitions.")

    # Target status
    value = body.get("value", "")
    new_lower = str(value).strip().lower()
    if not new_lower:
        return _error(400, "Field 'value' (target status) is required.")

    # Validate target status is a known task status
    all_task_statuses = {
        "open", "in-progress", "coding-complete", "committed", "pr",
        "merged-main", "deploy-init", "deploy-success", "coding-updates",
        "deployed", "closed",
    }
    if new_lower not in all_task_statuses:
        return _error(400, f"Unknown target status '{value}' for task.")

    # Capture current checkout state before borrowing
    was_checked_out = bool(item_data.get("active_agent_session", False))
    previous_session_id = str(item_data.get("active_agent_session_id", "")).strip()

    ddb = _get_ddb()
    key = _build_key(project_id, record_type, record_id)
    now = _now_z()

    # Step 1: Temporarily take ownership as the Cognito user (borrow)
    _update_sequenced(ddb,
        TableName=DYNAMODB_TABLE, Key=key,
        UpdateExpression=(
            "SET write_kind = :wk, active_agent_session = :t, active_agent_session_id = :aid, "
            "checkout_state = :checked_out, updated_at = :now"
        ),
        ExpressionAttributeValues={
            ":wk": {"S": "governed"},
            ":t": {"BOOL": True}, ":aid": _ser_s(cognito_user),
            ":checked_out": _ser_s("checked_out"), ":now": _ser_s(now),
        },
    )

    # Step 2: Apply status change with enriched evidence stamped for audit
    enriched_evidence = {
        **(transition_evidence if isinstance(transition_evidence, dict) else {}),
        "user_initiated": True,
        "user_note": user_note,
        "initiated_by": cognito_user,
        "initiated_at": now,
    }
    note_text = (
        f"[USER-INITIATED] Status changed to '{new_lower}' by {cognito_user}. "
        f"Note: {user_note}"
    )
    history_entry = {"M": {
        "timestamp": _ser_s(now), "status": _ser_s("worklog"),
        "description": _ser_s(note_text),
    }}
    evidence_json = json.dumps(enriched_evidence, separators=(",", ":"))

    # ENC-FTR-111 / ENC-TSK-H83: a human non-forward transition (regression or coding-updates
    # re-entry) auto-latches the auto_walk_opt_out circuit breaker and records an Artifact-Genesis
    # audit entry. This is the human path for tasks; the arc-walker can never clear the result.
    cur_status_nf = (item_data.get("status") or "").strip().lower()
    latch_nf, latch_reason = _is_task_non_forward(cur_status_nf, new_lower)
    hentry_list = [history_entry]
    if latch_nf:
        hentry_list.append(_opt_out_latch_history_entry(
            now, cognito_user, cur_status_nf, new_lower, latch_reason))

    # ENC-TSK-F41 / DOC-546B896390EA §5: even on the Cognito user-initiated
    # human-override path, closed_count must be incremented when the target
    # status is 'closed'. Atomic with the status SET so the FTR-076 v2 DESIGNS
    # gate observes the counter the instant the transition commits.
    ui_update_expr = (
        "SET #fld = :val, updated_at = :now, last_update_note = :note, "
        "transition_evidence = :te, "
        "sync_version = if_not_exists(sync_version, :zero) + :one, "
        "history = list_append(if_not_exists(history, :empty), :hentry)"
    )
    if latch_nf:
        ui_update_expr += ", auto_walk_opt_out = :optout"
    # ENC-TSK-S94 (ENC-ISS-908): the human-override advance allocated no version_seq,
    # so a PWA-initiated close was invisible to the feed delta. Splice the sequencing
    # fragment inside SET and BEFORE the closed_count ADD (ENC-TSK-P49); it stamps
    # write_kind in place of the local ":wk" assignment removed above.
    # ENC-TSK-S96-0A (W1.1): stamp closed_at on a task close, inside SET and
    # before the closed_count ADD (ENC-TSK-P49).
    _ui_cl_vals: Dict[str, Dict[str, str]] = {}
    if new_lower == "closed" and record_type == "task":
        _ui_cl_expr, _ui_cl_vals = _closed_at_set_parts(now)
        ui_update_expr += _ui_cl_expr
    _ui_vseq_expr, _ui_vseq_vals = _sequencing_parts_or_governed()
    ui_update_expr += _ui_vseq_expr
    if new_lower == "closed":
        ui_update_expr += " ADD closed_count :one"
    ui_attr_values = {
        ":val": _ser_value(new_lower), ":now": _ser_s(now),
        ":note": _ser_s(note_text), ":te": _ser_s(evidence_json),
        ":zero": {"N": "0"}, ":one": {"N": "1"},
        ":hentry": {"L": hentry_list}, ":empty": {"L": []},
    }
    ui_attr_values.update(_ui_vseq_vals)
    ui_attr_values.update(_ui_cl_vals)
    if latch_nf:
        ui_attr_values[":optout"] = {"BOOL": True}
    try:
        ddb.update_item(
            TableName=DYNAMODB_TABLE, Key=key,
            UpdateExpression=ui_update_expr,
            ExpressionAttributeNames={"#fld": "status"},
            ExpressionAttributeValues=ui_attr_values,
        )
    except Exception as exc:
        logger.error("user_initiated status update failed: %s", exc)
        return _error(500, "Database write failed.")
    if latch_nf:
        _emit_opt_out_latch_event(
            project_id, record_type, record_id, cur_status_nf, new_lower, latch_reason, cognito_user)

    # Step 3: Restore or release checkout (borrow-and-restore)
    if new_lower == "closed":
        # Always release on close — closed tasks must not remain checked out
        _update_sequenced(ddb,
            TableName=DYNAMODB_TABLE, Key=key,
            UpdateExpression=(
                "SET write_kind = :wk, active_agent_session = :f, active_agent_session_id = :empty_s, "
                "checkout_state = :checked_in, checked_in_by = :cib, checked_in_at = :now, "
                "updated_at = :now"
            ),
            ExpressionAttributeValues={
                ":wk": {"S": "governed"},
                ":f": {"BOOL": False}, ":empty_s": _ser_s(""),
                ":checked_in": _ser_s("checked_in"), ":cib": _ser_s(cognito_user),
                ":now": _ser_s(now),
            },
        )
    elif was_checked_out and previous_session_id and previous_session_id != cognito_user:
        # Restore previous agent's checkout so in-flight work is not disrupted
        _update_sequenced(ddb,
            TableName=DYNAMODB_TABLE, Key=key,
            UpdateExpression="SET write_kind = :wk, active_agent_session_id = :prev_id, updated_at = :now",
            ExpressionAttributeValues={
                ":wk": {"S": "governed"},
                ":prev_id": _ser_s(previous_session_id), ":now": _ser_s(now),
            },
        )
    else:
        # Task was not checked out before — release our temporary borrow
        _update_sequenced(ddb,
            TableName=DYNAMODB_TABLE, Key=key,
            UpdateExpression=(
                "SET write_kind = :wk, active_agent_session = :f, active_agent_session_id = :empty_s, "
                "checkout_state = :checked_in, checked_in_by = :cib, checked_in_at = :now, "
                "updated_at = :now"
            ),
            ExpressionAttributeValues={
                ":wk": {"S": "governed"},
                ":f": {"BOOL": False}, ":empty_s": _ser_s(""),
                ":checked_in": _ser_s("checked_in"), ":cib": _ser_s(cognito_user),
                ":now": _ser_s(now),
            },
        )

    return _response(200, {
        "success": True,
        "record_id": record_id,
        "field": "status",
        "value": new_lower,
        "updated_status": new_lower,
        "user_initiated": True,
        "initiated_by": cognito_user,
        "updated_at": now,
    })


# ---------------------------------------------------------------------------
# ENC-TSK-R28 (ENC-PLN-100 C2.3 / ruling A10): no-op write suppression.
#
# A generic single-field PATCH whose value already equals the stored value still
# costs a DynamoDB UpdateItem + a version_seq counter allocation and re-surfaces
# the record in the feed. When TRACKER_NOOP_SUPPRESSION=true such a write is
# answered 200 {"no_op": true} with ZERO DynamoDB writes.
#
# CARDINAL RULE: a suppressed write must NEVER cause a valid governance gate to
# fail. Suppression is therefore an allow-list-by-exclusion applied only at the
# very end of the generic path (after every validator / gate has already run, so
# no rejection is ever masked), and it never applies to:
#   * worklog / history appends, evidence appends (acceptance, transition,
#     documentation, deploy, merge, live-validation ... any *evidence* field),
#   * status writes (closed_count / checkout_count counters, transition
#     evidence, and the updated_at liveness read by stale_checkout_monitor),
#   * explicit touch / freshness fields (updated_at, sync_version, version_seq ..)
#     or a request carrying touch/force/transition_evidence/If-Match,
#   * documentation_evidence (read by the checkout_service P7 novelty-or-freshness
#     close gate),
#   * open / in-progress / checked-out tasks, whose updated_at IS the liveness
#     signal read by stale_checkout_monitor and checkout_service auto-checkout.
# Flag off (default) => today's behavior, byte for byte.
# ---------------------------------------------------------------------------
_NOOP_METRIC_NAMESPACE = "Enceladus/Tracker"
_NOOP_METRIC_NAME = "TrackerNoOpSuppressed"
_NOOP_NEVER_SUPPRESS_FIELDS = frozenset({
    # lifecycle / counters / checkout state
    "status", "closed_count", "checkout_count", "active_agent_session",
    "active_agent_session_id", "checkout_state", "checked_out_by", "checked_out_at",
    "checked_in_by", "checked_in_at",
    # append-only logs and their sidecars
    "history", "worklog", "last_update_note", "write_source", "extensions", "evidence_chain",
    # evidence carriers (also caught by the "evidence" substring rule below)
    "acceptance_criteria", "evidence", "documentation_evidence", "transition_evidence",
    "commit_sha", "deployment_ref",
    # explicit touch / freshness / revision fields
    "updated_at", "created_at", "touch", "last_touched_at", "last_activity_at",
    "sync_version", "version_seq", "feed_scope",
    # arc-walker circuit breaker: explicit sets record a governed history marker + event
    "auto_walk_opt_out",
})
_NOOP_NEVER_SUPPRESS_BODY_FLAGS = (
    "transition_evidence", "touch", "force", "remove_objective", "replace_objectives",
    "user_initiated",
)
_NOOP_LIVENESS_TASK_STATUSES = frozenset({"open", "in-progress"})


def _noop_suppression_enabled() -> bool:
    """Read at request time so the flag toggles (and rolls back) without a redeploy."""
    return os.environ.get("TRACKER_NOOP_SUPPRESSION", "false").strip().lower() == "true"


def _is_suppressible_noop(
    *,
    field: str,
    value: Any,
    raw_item: Dict[str, Any],
    item_data: Dict[str, Any],
    record_type: str,
    body: Dict[str, Any],
    if_match: Optional[str] = None,
) -> bool:
    """Pure decision: True only when writing ``value`` to ``field`` would be a
    provable no-op AND none of the never-suppress carve-outs apply.

    Equality is judged in DynamoDB typed form against the consistently-read stored
    attribute: exactly what the generic path would write (``_ser_value(value)``) must
    already be stored, and the attribute must already exist. Any type difference
    (e.g. "1" vs 1) or missing attribute therefore falls through to a real write.
    """
    fname = str(field or "").strip()
    if not fname or fname in _NOOP_NEVER_SUPPRESS_FIELDS or fname in _RELATION_ID_FIELDS:
        return False
    if "evidence" in fname.lower() or fname.startswith("_"):
        return False
    if if_match is not None:
        return False
    if isinstance(body, dict):
        for flag in _NOOP_NEVER_SUPPRESS_BODY_FLAGS:
            if body.get(flag):
                return False
    if record_type == "task":
        if item_data.get("active_agent_session"):
            return False
        if str(item_data.get("status", "") or "").strip().lower() in _NOOP_LIVENESS_TASK_STATUSES:
            return False
    if fname not in raw_item:
        return False
    try:
        return _ser_value(value) == raw_item[fname]
    except Exception:  # noqa: BLE001 - any doubt means "write"
        return False


def _emit_noop_suppressed_metric(project_id: str, record_type: str, field: str) -> None:
    """Emit CloudWatch metric TrackerNoOpSuppressed as an EMF log line on stdout.

    EMF (not put_metric_data): TrackerMutationRole holds no cloudwatch:PutMetricData
    and a synchronous API call would add latency to the very path being made cheaper.
    Only RecordType is a dimension (bounded cardinality); ProjectId/Field ride along
    as searchable properties. Never raises.
    """
    try:
        print(json.dumps({
            "_aws": {
                "Timestamp": int(time.time() * 1000),
                "CloudWatchMetrics": [{
                    "Namespace": _NOOP_METRIC_NAMESPACE,
                    "Dimensions": [["RecordType"]],
                    "Metrics": [{"Name": _NOOP_METRIC_NAME, "Unit": "Count"}],
                }],
            },
            "RecordType": str(record_type or "unknown"),
            _NOOP_METRIC_NAME: 1,
            "ProjectId": str(project_id or "unknown"),
            "Field": str(field or "unknown"),
        }, separators=(",", ":")))
    except Exception as exc:  # noqa: BLE001
        logger.warning("[ENC-TSK-R28] %s metric emit failed (non-fatal): %s", _NOOP_METRIC_NAME, exc)


def _handle_update_field(
    project_id: str,
    record_type: str,
    record_id: str,
    body: Dict,
    event: Optional[Dict] = None,
    claims: Optional[Dict] = None,
) -> Dict:
    """PATCH /{project}/{type}/{id} — update a single field on a record.

    Body: {"field": "status", "value": "in-progress", "write_source": {...}}
    Also supports legacy PWA actions: {"action": "close|note|reopen", "note": "..."}

    ENC-FTR-037: Task status changes require X-Checkout-Service-Key (checkout_service only).
    """
    # Detect PWA action vs MCP field update
    action = body.get("action")
    _train_refused = _train_actor_name_refusal(
        body, event, record_id, allowed=record_type == "task" and not action and body.get("field") == "status")
    if _train_refused:
        return _train_refused
    by_train = train_actor.claims_to_be(body)
    if action:
        return _handle_pwa_action(project_id, record_type, record_id, body, action, claims)

    _normalize_write_source(body)

    # ENC-ISS-441 / ENC-TSK-J93: SCI enforcement gate. Agent-origin field
    # updates (write_source.provider is a minted ENC-SES id) must present a
    # valid Session Claim ID BEFORE any state mutation below (user-initiated
    # advance, checkout/release branch, generic field write). Checkout-service
    # requests are exempt — the identical gate already ran at that edge.
    _sci_err = _sci_gate_for_request(body, event)
    if _sci_err:
        return _sci_err

    # ENC-TSK-S28-0D: a live idempotency marker returns the stored receipt byte-identical.
    _s28_key_val = _s28_idem_key(body)
    if _s28_key_val:
        _s28_stored = _s28_idem_lookup(DYNAMODB_TABLE, project_id, _s28_key_val)
        if _s28_stored is not None:
            return _s28_replay_response(_s28_stored)

    field = body.get("field", "").strip()
    value = body.get("value", "")
    # ENC-FTR-111 / ENC-TSK-H83: holds a latch-context dict when a human-initiated non-forward
    # transition of an issue/feature/plan must auto-latch auto_walk_opt_out (applied at the
    # generic write below). Task human reverts are latched in _apply_user_initiated_advance.
    _optout_latch: Optional[Dict[str, str]] = None
    if not field:
        return _tracker_field_validation_error(
            "Field 'field' is required (or use 'action' for PWA mutations).",
            field="field",
            record_id=record_id,
            record_type=record_type,
            expected_type="string",
            expected_format="single field name",
        )

    # ENC-TSK-F41 / DOC-546B896390EA §5: Counter fields closed_count and
    # checkout_count are server-side only. Reject any direct PATCH attempt from
    # agent / io / coordination callers with HTTP 400 RESERVED_FIELD. These
    # fields are incremented atomically by the same UpdateExpression that
    # performs the triggering state transition (checkout / close) below — they
    # are never writable by clients and must never be accepted via tracker.set.
    if field in _W11_SERVER_STAMPED_TIMESTAMPS:
        return _error(
            400,
            (
                f"Field '{field}' is server-stamped by the tracker lifecycle "
                f"handler and is not writable via tracker.set / tracker.create. "
                f"first_checked_out_at is stamped once on the first checkout; "
                f"closed_at is stamped on each close."
            ),
            code="RESERVED_FIELD",
            field=field,
            reason="server_side_only",
            rule_citation="ENC-TSK-S96-0A / DOC-B8285D689DAC section 1",
        )

    if field in _F41_RESERVED_COUNTER_FIELDS:
        return _error(
            400,
            (
                f"Field '{field}' is server-side only. It is incremented by the "
                f"tracker lifecycle handler on the triggering transition and is "
                f"not writable via tracker.set / tracker.create."
            ),
            code="RESERVED_FIELD",
            field=field,
            reason="server_side_only",
            rule_citation="ENC-TSK-F41 / DOC-546B896390EA §5",
        )

    if field in component_scope.SCOPE_FIELDS and not _is_checkout_service_writer(event):
        return _scope_field_refusal(field)

    if record_type == "task":
        _holder_refused = _task_holder_refusal(record_id, field, event, claims)
        if _holder_refused:
            return _holder_refused

    # ENC-FTR-052: Lesson append-only mutation enforcement
    if record_type == "lesson":
        if not ENABLE_LESSON_PRIMITIVE:
            return _error(400, "Lesson records are disabled. Set ENABLE_LESSON_PRIMITIVE=true to enable.")
        _LESSON_IMMUTABLE_FIELDS = {"observation", "provenance", "evidence_chain", "extensions"}
        if field == "observation":
            return _tracker_field_validation_error(
                "The 'observation' field is immutable after creation. Extend understanding via the extend endpoint.",
                field=field, record_id=record_id, record_type=record_type,
                expected_type="immutable",
                governed_rules=["observation is immutable after create (ENC-FTR-052). Use extensions to add context."],
            )
        if field == "extensions":
            return _tracker_field_validation_error(
                "The 'extensions' field is append-only. Use POST /{project}/lesson/{id}/extend to add extensions.",
                field=field, record_id=record_id, record_type=record_type,
                expected_type="append_only",
                governed_rules=["extensions is append-only via the extend sub-resource (ENC-FTR-052)."],
            )
        if field == "evidence_chain":
            return _tracker_field_validation_error(
                "The 'evidence_chain' field is append-only. Use POST /{project}/lesson/{id}/extend with evidence_ids.",
                field=field, record_id=record_id, record_type=record_type,
                expected_type="append_only",
                governed_rules=["evidence_chain is append-only via extensions (ENC-FTR-052)."],
            )

    # ENC-ISS-140: subtask_ids immutability enforcement.
    # Once a task has subtask_ids set and is past 'open' status (or has been checked out),
    # entries cannot be removed — only appended. This prevents agents from clearing
    # subtask_ids to bypass the ENC-ISS-106 subtask completion gate.
    if record_type == "task" and field == "subtask_ids":
        try:
            current_status = (item_data.get("status", "") or "").strip().lower()
            has_been_checked_out = bool(item_data.get("checked_out_at"))
            # ENC-ISS-242: item_data is deserialized (Python list), not raw DynamoDB format.
            # Previous code used .get("L", [])/.get("S", "") which raised AttributeError on lists.
            existing_subtask_ids = set()
            raw_subtask_ids = item_data.get("subtask_ids") or []
            if isinstance(raw_subtask_ids, list):
                for st in raw_subtask_ids:
                    existing_subtask_ids.add(str(st).strip())
            existing_subtask_ids.discard("")
            if existing_subtask_ids and (current_status != "open" or has_been_checked_out):
                new_subtask_ids = set()
                if isinstance(value, list):
                    new_subtask_ids = {str(v).strip() for v in value if str(v).strip()}
                removed = existing_subtask_ids - new_subtask_ids
                if removed:
                    return _tracker_field_validation_error(
                        f"Cannot remove entries from subtask_ids on a task that is past 'open' "
                        f"status or has been checked out (current status: '{current_status}'). "
                        f"subtask_ids is append-only to preserve the ENC-ISS-106 subtask "
                        f"completion gate. Attempted to remove: {', '.join(sorted(removed))}",
                        field=field, record_id=record_id, record_type=record_type,
                        expected_type="append_only",
                        governed_rules=[
                            "subtask_ids is append-only once task leaves 'open' or has been checked out (ENC-ISS-140).",
                            "Use PWA user_initiated path to override if needed.",
                        ],
                    )
        except Exception as e:
            logger.warning("subtask_ids immutability check failed (non-blocking): %s", e)

    # ENC-FTR-058 / ENC-TSK-C09: Plan objectives_set immutability enforcement
    # Objectives are append-only unless: plan is 'incomplete', or a governed removal/replacement
    # signal is present from the MCP server's plan.remove_objective / plan.replace_objectives actions.
    if record_type == "plan" and field == "objectives_set":
        is_governed_removal = body.get("remove_objective") is True
        is_governed_replacement = body.get("replace_objectives") is True
        try:
            key = {"project_id": {"S": project_id}, "record_id": {"S": f"plan#{record_id}"}}
            resp = _get_ddb().get_item(TableName=DYNAMODB_TABLE, Key=key, ConsistentRead=True)
            plan_item = resp.get("Item", {})
            plan_status = (plan_item.get("status", {}).get("S", "") or "").strip().lower()

            # Governed replacement is only allowed in 'drafted' status
            if is_governed_replacement and plan_status != "drafted":
                return _tracker_field_validation_error(
                    f"Bulk replacement of objectives is only permitted in drafted status. "
                    f"Use plan.add_objective or plan.remove_objective to modify an active plan. "
                    f"Current plan status: {plan_status}.",
                    field=field, record_id=record_id, record_type=record_type,
                    expected_type="drafted_only",
                    governed_rules=["plan.replace_objectives requires plan status 'drafted' (ENC-TSK-C09)."],
                )

            # Skip append-only enforcement for governed removals, replacements, or incomplete status
            if not is_governed_removal and not is_governed_replacement and plan_status != "incomplete":
                # Semantic set-difference on task IDs (ENC-TSK-C09: fix superset false-positive)
                existing_objectives = {
                    obj.get("S", "").strip()
                    for obj in plan_item.get("objectives_set", {}).get("L", [])
                    if obj.get("S", "").strip()
                }
                new_objectives = set()
                if isinstance(value, list):
                    new_objectives = {str(v).strip() for v in value if str(v).strip()}
                removed = existing_objectives - new_objectives
                if removed:
                    return _tracker_field_validation_error(
                        f"Cannot remove objectives from plan when status is '{plan_status}'. "
                        f"Objectives are append-only unless plan transitions to 'incomplete'. "
                        f"Attempted to remove: {', '.join(sorted(removed))}",
                        field=field, record_id=record_id, record_type=record_type,
                        expected_type="append_only",
                        governed_rules=["Plan objectives_set is append-only unless status is 'incomplete' (ENC-FTR-058)."],
                    )
        except Exception as exc:
            logger.warning("Failed to validate objectives_set immutability: %s", exc)

    if field == "acceptance_criteria":
        normalized_criteria, normalize_error = _normalize_acceptance_criteria_value(record_type, value)
        if normalize_error:
            return _tracker_field_validation_error(
                normalize_error,
                field=field,
                record_id=record_id,
                record_type=record_type,
                expected_type="array",
                expected_format="non-empty array of criteria",
            )
        refusal = _set_cannot_accept_refusal(project_id, record_type, record_id, normalized_criteria)
        if refusal:
            return refusal
        value = normalized_criteria

    # ENC-TSK-783 / ENC-ISS-099: Coerce evidence JSON strings to proper List type so the
    # value is stored as DynamoDB {"L": [...]} instead of {"S": "[{...}]"}.
    if field == "evidence":
        normalized_evidence, evidence_error = _normalize_evidence_value(value)
        if evidence_error:
            return _tracker_field_validation_error(
                evidence_error,
                field=field,
                record_id=record_id,
                record_type=record_type,
                expected_type="array",
                expected_format="array of evidence objects with description + steps_to_duplicate",
            )
        value = normalized_evidence

    # ENC-ISS-059: Coerce related_*_ids JSON strings to proper List type so the
    # value is stored as DynamoDB {"L": [...]} instead of {"S": "[\"ENC-TSK-...\"]"}.
    if field in _RELATION_ID_FIELDS:
        normalized_ids, ids_error = _normalize_related_ids_value(value)
        if ids_error:
            return _tracker_field_validation_error(
                ids_error,
                field=field,
                record_id=record_id,
                record_type=record_type,
                expected_type="array",
                expected_format="array of tracker record IDs",
            )
        value = normalized_ids

    # ENC-FTR-111 / ENC-TSK-H83: auto_walk_opt_out is a real boolean (coerce string inputs), and
    # the Universal Arc-Walker can NEVER clear the circuit breaker. A clear (set false) originating
    # from the reserved arc-walker write_source is rejected; humans/agents may set or clear freely.
    if field == "auto_walk_opt_out":
        value = _coerce_bool(value)
        if value is False:
            _ws_guard = _normalize_write_source(body)
            _actor = str(_ws_guard.get("provider", "")).strip().lower()
            _chan = str(_ws_guard.get("channel", "")).strip().lower()
            if ARC_WALKER_ACTOR in (_actor, _chan):
                return _error(
                    403,
                    "The Universal Arc-Walker (system:arc-walker) cannot clear auto_walk_opt_out. "
                    "The circuit breaker is cleared only by an explicit human or agent "
                    "tracker.set(field='auto_walk_opt_out', value=false). (ENC-FTR-111 AC-2 / ENC-TSK-H83)",
                    code="ARC_WALKER_OPT_OUT_IMMUTABLE",
                    field=field,
                )

    ddb = _get_ddb()
    key = _build_key(project_id, record_type, record_id)

    # Fetch existing record
    try:
        raw_item = _get_record_raw(project_id, record_type, record_id)
    except Exception as exc:
        logger.error("get_item failed: %s", exc)
        return _error(500, "Database read failed.")

    if raw_item is None:
        return _error(404, f"Record not found: {record_id}")

    item_data = _deser_item(raw_item)
    warnings: List[str] = []

    # --- ENC-TSK-L47: If-Match / HTTP 409 per-record revision contract ---
    # Own lightweight counter (sync_version), decoupled from ENC-TSK-L27's version_seq.
    # Absent header preserves today's unconditional-write behavior (backward compatible).
    try:
        _current_rev = int(item_data.get("sync_version", 0) or 0)
    except (TypeError, ValueError):
        _current_rev = 0
    _if_match = _extract_if_match(event)
    if _if_match is not None and _if_match != str(_current_rev):
        return _error(
            409,
            f"If-Match revision mismatch: client expected revision '{_if_match}', "
            f"server is at revision {_current_rev}.",
            code="REVISION_CONFLICT",
            field=field,
            record_id=record_id,
            record_type=record_type,
            expected_revision=_if_match,
            current_revision=_current_rev,
            current=item_data,
        )

    # --- ENC-TSK-V49: a task of a train, moved by the server. The rule reads the train record, and it stands in for the
    # holder's claim below; every other gate stays. The write then holds only for the revision that was judged.
    if by_train:
        try:
            _train_refused, body["transition_evidence"] = train_actor.judge_status(
                ddb, CHECKOUT_TOKENS_TABLE, body, item_data, project_id, record_id)
        except train_actor.TrainReadFailed:
            return _train_read_error()
        if _train_refused:
            return _train_actor_error(_train_refused, record_id)
        _if_match = str(_current_rev)

    # --- ENC-ISS-092: user-initiated transitions (Cognito-only, bypass checkout gate) ---
    # Must be checked BEFORE session-ownership enforcement and the ENC-FTR-037 gate so
    # human operators can transition tasks that are checked out by another agent.
    if field == "status" and record_type == "task" and not by_train:
        te_pre = body.get("transition_evidence") or {}
        if te_pre.get("user_initiated"):
            return _apply_user_initiated_advance(
                project_id, record_type, record_id, body, item_data, claims
            )

    # --- ENC-TSK-U27-0G (R4.5): while a scope latch is set, only the checkout service writes
    # fields. Checkout and release stay open, and so does io's signed-in advance above (R4.8).
    # ENC-TSK-U28-0J (ENC-ISS-A46): and so does the correction of the task's components, under
    # the ownership rule below. The latch stays until the next checkout.
    if (record_type == "task" and field not in ("active_agent_session", component_scope.CORRECTION_FIELD)
            and item_data.get("scope_latch")
            and not _is_checkout_service_writer(event)):
        _latched = component_scope.latch_refusal(_get_ddb(), COMPONENTS_TABLE, item_data, task_id=record_id)
        if _latched:
            return _error(
                409, _latched["message"], code=_latched["code"],
                field=field, record_id=record_id, **_latched["details"],
            )

    # --- Session ownership enforcement ---
    if field != "active_agent_session" and not by_train:
        ws = _normalize_write_source(body)
        current_session = item_data.get("active_agent_session", False)
        current_session_id = str(item_data.get("active_agent_session_id", "")).strip()
        provider = str(ws.get("provider", "")).strip()
        if current_session and current_session_id:
            if not provider:
                return _error(
                    400,
                    f"Record is checked out by '{current_session_id}'. "
                    "write_source.provider is required for modifications.",
                )
            if current_session_id != provider:
                return _error(409, f"Record is checked out by '{current_session_id}'. Cannot modify.")

    # --- Validation for specific fields ---
    if field == "priority":
        normalized_priority = str(value or "").strip()
        if normalized_priority and normalized_priority not in _VALID_PRIORITIES:
            return _tracker_field_validation_error(
                f"Invalid priority '{normalized_priority}'. Allowed: {list(_VALID_PRIORITIES)}",
                field=field,
                record_id=record_id,
                record_type=record_type,
                expected_type="enum",
                allowed_values=list(_VALID_PRIORITIES),
            )

    if field == "category":
        normalized_category = str(value or "").strip()
        allowed_categories = sorted(_VALID_CATEGORIES.get(record_type, set()))
        if normalized_category and normalized_category not in _VALID_CATEGORIES.get(record_type, set()):
            return _tracker_field_validation_error(
                f"Invalid category '{normalized_category}' for {record_type}. Allowed: {allowed_categories}",
                field=field,
                record_id=record_id,
                record_type=record_type,
                expected_type="enum",
                allowed_values=allowed_categories,
            )

    if field == "transition_type":
        normalized_transition_type = str(value or "").strip().lower()
        if normalized_transition_type not in _VALID_TRANSITION_TYPES:
            return _tracker_field_validation_error(
                f"Invalid transition_type '{value}'. Allowed: {list(_VALID_TRANSITION_TYPES)}",
                field=field,
                record_id=record_id,
                record_type=record_type,
                expected_type="enum",
                allowed_values=list(_VALID_TRANSITION_TYPES),
                governed_rules=[
                    "transition_type selects the lifecycle arc and should be set before checkout.",
                ],
            )
        # ENC-TSK-B07: Immutability enforcement for no_code and code_only.
        # Once set, these types cannot be changed. Other types can be tightened.
        current_tt = (item_data.get("transition_type") or "").strip().lower()
        if current_tt:
            if is_immutable_type(current_tt) and normalized_transition_type != current_tt:
                logger.warning(
                    "IMMUTABILITY VIOLATION: %s transition_type change blocked: "
                    "'%s' -> '%s' (current is immutable)",
                    record_id, current_tt, normalized_transition_type,
                )
                return _error(
                    422,
                    f"transition_type '{current_tt}' is immutable once set and cannot be "
                    f"changed to '{normalized_transition_type}'. Release the task and create "
                    "a new one with the desired transition_type.",
                    field=field,
                    record_id=record_id,
                    record_type=record_type,
                    expected_type="enum",
                    violations=[{
                        "field": "transition_type",
                        "current_value": current_tt,
                        "rejected_value": normalized_transition_type,
                        "rule": "no_code and code_only transition_types are immutable once set",
                    }],
                )
            if is_immutable_type(normalized_transition_type) and current_tt != normalized_transition_type:
                logger.warning(
                    "IMMUTABILITY VIOLATION: %s transition_type change blocked: "
                    "'%s' -> '%s' (target is immutable and differs from current)",
                    record_id, current_tt, normalized_transition_type,
                )
                return _error(
                    422,
                    f"Cannot set transition_type to immutable value '{normalized_transition_type}' "
                    f"when current value is '{current_tt}'. The task must be created with "
                    f"'{normalized_transition_type}' from the start.",
                    field=field,
                    record_id=record_id,
                    record_type=record_type,
                    expected_type="enum",
                    violations=[{
                        "field": "transition_type",
                        "current_value": current_tt,
                        "rejected_value": normalized_transition_type,
                        "rule": "no_code and code_only can only be set as the initial transition_type",
                    }],
                )

    if field == "status":
        # ENC-FTR-037: Task status transitions must go through checkout_service.
        # Direct calls (MCP tracker_set, PWA) are rejected with a clear redirect message.
        # ENC-TSK-U28-0I: also while CHECKOUT_SERVICE_KEY is not configured. The caller has to be
        # the checkout service itself, so a holder of the shared internal key cannot move a task
        # past the scope check. io's signed-in advance was answered above (user_initiated).
        if record_type == "task" and not _is_checkout_service_writer(event):
            return _error(
                403,
                "Task status transitions must be made via the checkout service. "
                "Use the advance_task_status MCP tool or POST "
                "/api/v1/checkout/{project}/task/{task_id}/advance.",
                code="CHECKOUT_SERVICE_REQUIRED",
                field="status",
                record_id=record_id,
                record_type=record_type,
                expected_type="enum",
                expected_format="task lifecycle transition via checkout service",
                example_fix={
                    "tool": "advance_task_status",
                    "arguments": {
                        "record_id": record_id,
                        "target_status": str(value).strip().lower(),
                        "provider": "<provider>",
                        "governance_hash": "<governance_hash>",
                    },
                },
            )

        current_status = item_data.get("status", "").strip().lower()
        new_lower = value.strip().lower()
        closing = new_lower in ("closed", "completed", "complete")
        transition_evidence = body.get("transition_evidence", {})
        if not isinstance(transition_evidence, dict):
            transition_evidence = {}

        if record_type == "task" and current_status != new_lower and not by_train:
            ws = _normalize_write_source(body)
            provider = str(ws.get("provider", "")).strip()
            current_session = bool(item_data.get("active_agent_session"))
            current_session_id = str(item_data.get("active_agent_session_id", "")).strip()
            if not provider:
                return _tracker_field_validation_error(
                    "Task status transitions require write_source.provider (agent identity).",
                    field=field,
                    record_id=record_id,
                    record_type=record_type,
                    expected_type="string",
                    expected_format="checked-out agent identity",
                )
            if not current_session or not current_session_id:
                return _error(
                    409,
                    "Task status transitions require an active checkout. "
                    "Check out the task before changing status.",
                )
            if provider != current_session_id:
                return _error(
                    409,
                    f"Task is checked out by '{current_session_id}'. "
                    f"Cannot transition status as '{provider}'.",
                )

        # Enforce valid transitions — forward + revert (ENC-FTR-022)
        is_revert = False
        _lifecycle_owned = False
        # ENC-TSK-H46 / B63 Phase 2A: when the flag is ON, the Lifecycle Service is the SOLE
        # authority for transition_type_matrix validation, STRICTNESS_RANK, and subtask gates on
        # task status transitions. FAIL-CLOSED — an invoke failure rejects the transition; the
        # inline validators below run only as the flag-OFF rollback path (zero inline fallback).
        if record_type == "task" and current_status != new_lower and _lifecycle_service_enabled():
            _lc_verdict = _invoke_lifecycle_service({
                "action": "validate_transition",
                "project_id": project_id,
                "record_type": record_type,
                "record_id": record_id,
                "current_status": current_status,
                "target_status": new_lower,
                "transition_type": (item_data.get("transition_type") or "github_pr_deploy").strip().lower(),
                "transition_evidence": transition_evidence,
                "components": item_data.get("components") or [],
                "subtask_ids": item_data.get("subtask_ids") or [],
                "is_checkout_service_request": _is_checkout_service_writer(event),
            })
            if _lc_verdict is None:
                return _error(
                    503,
                    "Lifecycle Service unavailable; transition rejected (fail-closed, ENC-TSK-H46). "
                    "Retry shortly, or disable the enable_lifecycle_service_extraction flag to fall "
                    "back to inline validation.",
                    code="LIFECYCLE_SERVICE_UNAVAILABLE",
                    retryable=True,
                )
            if not _lc_verdict.get("allow"):
                _lc_err = _lc_verdict.get("error") or {}
                return _error(
                    int(_lc_err.get("status", 400) or 400),
                    _lc_err.get("message", "Lifecycle Service rejected the transition."),
                    code=_lc_err.get("code", "INVALID_INPUT"),
                    **(_lc_err.get("details") or {}),
                )
            is_revert = bool(_lc_verdict.get("is_revert"))
            _lifecycle_owned = True

        if not _lifecycle_owned and current_status != new_lower:
            type_transitions = _VALID_TRANSITIONS.get(record_type, {})
            valid_next = type_transitions.get(current_status, set())
            revert_targets = _REVERT_TRANSITIONS.get(record_type, {}).get(current_status, set())

            # ENC-ISS-092: For checkout-service-authenticated requests, expand valid_next
            # to include transition_type-specific shortcuts that bypass standard arc stages.
            # The checkout service already validated the transition against
            # ALLOWED_TRANSITIONS_BY_TYPE; here we just allow the write to succeed.
            if record_type == "task" and _is_checkout_service_writer(event):
                task_tt = (item_data.get("transition_type") or "github_pr_deploy").strip().lower()
                if task_tt == "no_code" and current_status == "coding-complete":
                    # no_code arc: coding-complete → closed (skips committed/pr/merged-main/deploy)
                    valid_next = valid_next | {"closed"}
                elif task_tt == "code_only" and current_status == "merged-main":
                    # code_only arc: merged-main → closed (skips deploy-init/deploy-success)
                    valid_next = valid_next | {"closed"}

            if new_lower in valid_next:
                pass  # valid forward transition
            elif new_lower in revert_targets:
                revert_reason = transition_evidence.get("revert_reason", "").strip()
                if not revert_reason:
                    return _error(400,
                        f"Reverting {record_type} from '{current_status}' to '{new_lower}' "
                        f"requires transition_evidence.revert_reason")
                is_revert = True
            elif valid_next or revert_targets:
                transition_governed_rules = [
                    f"valid revert targets require transition_evidence.revert_reason: {sorted(revert_targets)}",
                ]
                # ENC-TSK-D77: Enrich lesson transition errors with gate requirements
                if record_type == "lesson":
                    target = new_lower
                    gate = _LESSON_TRANSITION_GATES.get(target)
                    if gate:
                        transition_governed_rules.append(
                            f"Gate requirements for '{target}': {json.dumps(gate, indent=None)}"
                        )
                return _tracker_field_validation_error(
                    (
                        f"Invalid status transition for {record_type}: "
                        f"'{current_status}' -> '{value}'. "
                        f"Valid forward: {sorted(valid_next)}. "
                        f"Valid revert (with revert_reason): {sorted(revert_targets)}"
                    ),
                    field=field,
                    record_id=record_id,
                    record_type=record_type,
                    expected_type="enum",
                    allowed_values=sorted(valid_next),
                    governed_rules=transition_governed_rules,
                )

        # --- ENC-FTR-111 / ENC-TSK-H83: auto_walk_opt_out latch on human non-forward transition ---
        # Issue/feature/plan human-initiated reverts latch the circuit breaker here (the generic
        # write below applies it + emits the Artifact-Genesis record). Task human reverts go through
        # _apply_user_initiated_advance; agent/MCP transitions (internal-key) never latch.
        if record_type in ("issue", "feature", "plan") and is_revert and _is_human_request(claims):
            _optout_latch = {
                "from": current_status, "to": new_lower,
                "reason": "regression", "by": _human_actor(claims),
            }

        # --- ENC-ISS-155: Plan completion gate ---
        # When setting a plan to 'complete', validate all objectives_set entries
        # are in a terminal status (closed/completed/complete/archived).
        if record_type == "plan" and new_lower == "complete" and not is_revert:
            # item_data is already deserialized — objectives_set is a plain list of strings
            raw_objectives = item_data.get("objectives_set", [])
            if isinstance(raw_objectives, dict):
                # DynamoDB format fallback (raw get_item response)
                objective_ids = [o.get("S", "") for o in raw_objectives.get("L", []) if o.get("S", "")]
            else:
                objective_ids = [str(o).strip() for o in (raw_objectives or []) if str(o).strip()]
            if not objective_ids:
                return _tracker_field_validation_error(
                    "Cannot complete plan with empty objectives_set. "
                    "Add at least one objective before completing.",
                    field=field, record_id=record_id, record_type=record_type,
                    expected_type="gate",
                    governed_rules=["Plan completion requires all objectives in terminal status (ENC-ISS-155)."],
                )
            terminal_statuses = {"closed", "completed", "complete", "archived"}
            lagging = []
            for obj_id in objective_ids:
                obj_status = _plan_objective_status(obj_id, project_id)
                if obj_status not in terminal_statuses:
                    lagging.append({"id": obj_id, "status": obj_status})
            if lagging:
                lagging_summary = ", ".join(f"{l['id']} ({l['status']})" for l in lagging)
                return _tracker_field_validation_error(
                    f"Cannot complete plan: {len(lagging)} objective(s) not in terminal status. "
                    f"Lagging: {lagging_summary}. "
                    "All objectives must reach closed/completed/archived before plan completion.",
                    field=field, record_id=record_id, record_type=record_type,
                    expected_type="gate",
                    governed_rules=["Plan completion requires all objectives in terminal status (ENC-ISS-155)."],
                )

        # --- Evidence-gated forward transitions (ENC-FTR-022 / ENC-FTR-035) ---
        # Evidence gates apply to forward transitions only; reverts use revert_reason instead.
        # ENC-FTR-037: commit_sha gate moved from "pushed" → "committed" (pushed renamed to pr).
        # When checkout_service (Step 3) is deployed, this gate moves there; tracker_mutation
        # will only accept "committed" transitions from checkout_service via X-Checkout-Service-Key.
        if not is_revert and record_type == "task" and new_lower == "committed":
            commit_sha = transition_evidence.get("commit_sha", "").strip()
            if not commit_sha:
                return _tracker_field_validation_error(
                    "Cannot transition to 'committed': transition_evidence.commit_sha required",
                    field="status",
                    record_id=record_id,
                    record_type=record_type,
                    expected_type="object",
                    expected_format="transition_evidence.commit_sha (40-char hex SHA)",
                )
            if not re.match(r'^[0-9a-f]{40}$', commit_sha.lower()):
                return _tracker_field_validation_error(
                    f"Invalid commit_sha: expected 40-char hex. Got: '{commit_sha}'",
                    field="status",
                    record_id=record_id,
                    record_type=record_type,
                    expected_type="object",
                    expected_format="transition_evidence.commit_sha (40-char hex SHA)",
                )
            owner = transition_evidence.get("owner")
            repo = transition_evidence.get("repo")
            if not owner or not repo:
                resolved_owner, resolved_repo = _resolve_github_repo(project_id)
                owner = owner or resolved_owner
                repo = repo or resolved_repo
            if not owner or not repo:
                return _tracker_field_validation_error(
                    (
                        f"Cannot resolve GitHub repo for project '{project_id}'. "
                        "Provide owner and repo in transition_evidence, or set the "
                        "project's repo field in the projects table."
                    ),
                    field="status",
                    record_id=record_id,
                    record_type=record_type,
                    expected_type="object",
                    expected_format="transition_evidence.owner + transition_evidence.repo",
                )
            valid, reason = _validate_commit_via_github(owner, repo, commit_sha)
            if not valid:
                return _tracker_field_validation_error(
                    f"GitHub commit validation failed for {commit_sha}: {reason}",
                    field="status",
                    record_id=record_id,
                    record_type=record_type,
                    expected_type="object",
                    expected_format="transition_evidence.commit_sha validated against GitHub",
                )

        if not _lifecycle_owned and not is_revert and record_type == "task" and new_lower == "merged-main" \
                and not _is_checkout_service_writer(event):
            # ENC-ISS-095: Skip merge_evidence requirement for checkout-service requests.
            # The checkout service validates pr_id + merged_at via GitHub API before writing;
            # requiring a free-text merge_evidence string here adds no governance value and
            # blocks the standard checkout lifecycle. Non-checkout-service PATCH requests
            # (e.g., direct PWA mutations) still require merge_evidence for backward compat.
            merge_evidence = transition_evidence.get("merge_evidence", "").strip()
            if not merge_evidence:
                return _tracker_field_validation_error(
                    "Cannot transition to 'merged-main': transition_evidence.merge_evidence required",
                    field="status",
                    record_id=record_id,
                    record_type=record_type,
                    expected_type="object",
                    expected_format="transition_evidence.merge_evidence (non-empty string)",
                )

        if not _lifecycle_owned and not is_revert and record_type == "task" and new_lower == "deploy-success":
            # ENC-FTR-059: Matrix-driven deploy evidence validation (v{MATRIX_VERSION}).
            # Replaces hardcoded if/else branching with registry lookup.
            task_transition_type = (item_data.get("transition_type") or "github_pr_deploy").strip().lower()
            validator_entry = _DEPLOY_SUCCESS_VALIDATORS.get(task_transition_type)
            if validator_entry:
                ev_key, validator_fn, format_desc = validator_entry
                ev_err = validator_fn(transition_evidence.get(ev_key))
                if ev_err:
                    return _tracker_field_validation_error(
                        ev_err,
                        field="status",
                        record_id=record_id,
                        record_type=record_type,
                        expected_type="object",
                        expected_format=format_desc,
                    )
            else:
                # Unknown transition_type at deploy-success — fall back to deploy_evidence
                de_err = _validate_deploy_evidence(transition_evidence.get("deploy_evidence"))
                if de_err:
                    return _tracker_field_validation_error(
                        de_err,
                        field="status",
                        record_id=record_id,
                        record_type=record_type,
                        expected_type="object",
                        expected_format=(
                            "transition_evidence.deploy_evidence with id, name, run_id, "
                            "head_sha, status, conclusion, started_at, completed_at"
                        ),
                    )

        if not _lifecycle_owned and not is_revert and record_type == "task" and new_lower == "closed" and current_status == "deploy-success":
            live_validation_evidence = transition_evidence.get("live_validation_evidence", "").strip()
            if not live_validation_evidence:
                return _tracker_field_validation_error(
                    (
                        "Cannot transition to 'closed': transition_evidence.live_validation_evidence required. "
                        "Use ENC-FTR-032 (Cognito PWA diagnostics) to capture evidence autonomously, "
                        "or provide a manual confirmation string."
                    ),
                    field="status",
                    record_id=record_id,
                    record_type=record_type,
                    expected_type="object",
                    expected_format="transition_evidence.live_validation_evidence (non-empty string)",
                )

        if record_type == "feature" and new_lower == "production":
            prod_err = _validate_feature_production_gate(project_id, item_data)
            if prod_err:
                return prod_err

        # Hard enforcement of governed fields on close
        if record_type == "feature" and closing:
            if not item_data.get("user_story"):
                return _error(400, "Cannot complete feature: user_story is required.")
            ac_list = item_data.get("acceptance_criteria", [])
            if not ac_list:
                return _error(400, "Cannot complete feature: acceptance_criteria is required (min 1).")
            unvalidated = []
            for i, ac in enumerate(ac_list):
                if isinstance(ac, dict):
                    desc = ac.get("description", f"criterion[{i}]")
                    if not ac.get("evidence_acceptance", False):
                        unvalidated.append(f"[{i}] {desc}")
                elif isinstance(ac, str):
                    unvalidated.append(f"[{i}] {ac}")
            if unvalidated:
                return _error(400,
                    "Cannot complete feature: not all acceptance criteria validated. "
                    "Unvalidated:\n" + "\n".join(unvalidated))
        elif record_type == "feature" and not closing:
            if not item_data.get("user_story"):
                warnings.append("Feature missing governed field: user_story")
            if not item_data.get("acceptance_criteria"):
                warnings.append("Feature missing governed field: acceptance_criteria")

        if record_type == "issue" and closing:
            if not item_data.get("evidence"):
                return _error(400, "Cannot close issue: evidence is required (min 1).")

    if field == "parent" and value.strip():
        parent_type = None
        if "-TSK-" in value:
            parent_type = "task"
        elif "-ISS-" in value:
            parent_type = "issue"
        elif "-FTR-" in value:
            parent_type = "feature"
        elif "-PLN-" in value:
            parent_type = "plan"
        if parent_type and parent_type != record_type:
            return _tracker_field_validation_error(
                (
                    f"Parent must be the same record type. This is a {record_type} "
                    f"but parent '{value}' is a {parent_type}."
                ),
                field=field,
                record_id=record_id,
                record_type=record_type,
                expected_type="string",
                expected_format=f"{record_type.upper()} ID",
            )

    if field == "primary_task":
        if record_type not in ("feature", "issue"):
            return _tracker_field_validation_error(
                "primary_task is only valid on feature/issue records.",
                field=field,
                record_id=record_id,
                record_type=record_type,
                expected_type="string",
                expected_format="feature or issue task ID",
            )
        if value.strip() and "-TSK-" not in value:
            return _tracker_field_validation_error(
                f"primary_task must reference a task ID. Got: '{value}'.",
                field=field,
                record_id=record_id,
                record_type=record_type,
                expected_type="string",
                expected_format="task ID containing -TSK-",
            )

    # ENC-TSK-S96-0F (ENC-PLN-108 W1.6): wave is task-only (same posture as primary_task above:
    # HTTP 400 through _tracker_field_validation_error). `value` is normalised to the trimmed
    # string here, so the generic write below stores it and the response echoes it.
    if field == "wave":
        if record_type != "task":
            return _tracker_field_validation_error(
                f"wave is only valid on task records, not {record_type}.",
                field=field,
                record_id=record_id,
                record_type=record_type,
                expected_type="string",
                expected_format="short plan-wave label on a task",
            )
        value, _wave_err = _normalize_wave(value)
        if _wave_err:
            return _tracker_field_validation_error(
                _wave_err,
                field=field,
                record_id=record_id,
                record_type=record_type,
                expected_type="string",
                expected_format=f"string of at most {_WAVE_MAX_LENGTH} characters, no control characters; empty clears",
            )

    # ENC-TSK-U27-0B (R4.3, I7): the same check as at create. The stored value is the list
    # (a JSON string is converted, as create does).
    if field == "components" and record_type == "task":
        value, _components_refused = component_scope.check_components(
            _get_ddb(), COMPONENTS_TABLE, value,
            project_id=project_id, point="tracker.set", task_id=record_id, closed_at=item_data.get("closed_at"),
        )
        if _components_refused:
            return _error(
                400, _components_refused["message"], code=_components_refused["code"],
                record_id=record_id, **_components_refused["details"],
            )

    now = _now_z()
    note_suffix = _write_source_note_suffix(body)

    # --- Session checkout/release ---
    if field == "active_agent_session":
        checking_out = value if isinstance(value, bool) else str(value).strip().lower() in ("true", "1", "yes")
        ws = _normalize_write_source(body)
        agent_id = str(ws.get("provider", "")).strip()

        if checking_out:
            if not agent_id:
                return _error(400, "Checkout requires write_source.provider as agent identity.")
            checkout_note = f"Agent session checkout by {agent_id}{note_suffix}"
            history_entry = {"M": {
                "timestamp": _ser_s(now), "status": _ser_s("worklog"),
                "description": _ser_s(checkout_note),
            }}
            # ENC-TSK-F41 / DOC-546B896390EA §5: atomically increment checkout_count
            # on every successful checkout transaction for task records. The ADD
            # action on a non-existent attribute treats it as 0, which preserves
            # pre-FTR-076-v2 records and survives the fail-closed IMPLEMENTS gate
            # semantic. Invocation path is checkout.task → checkout_service._handle_checkout
            # → tracker_mutation PATCH (field=active_agent_session value=True) →
            # this UpdateExpression. Atomic with the state transition itself.
            checkout_update_expr = (
                "SET write_kind = :wk, active_agent_session = :t, active_agent_session_id = :aid, "
                "checkout_state = :checked_out, checked_out_by = :aid, checked_out_at = :now, "
                "updated_at = :now, last_update_note = :note, write_source = :wsrc, "
                "sync_version = if_not_exists(sync_version, :zero) + :one, "
                "history = list_append(if_not_exists(history, :empty), :hentry)"
            )
            if record_type == "task":
                # ENC-TSK-S96-0A (ENC-PLN-108 W1.1): stamp first_checked_out_at on
                # the FIRST checkout only. if_not_exists makes the write idempotent,
                # so a re-checkout leaves the original instant untouched, which is
                # what the lens needs to start a task's bar. The assignment sits
                # INSIDE SET and BEFORE the ADD below (ENC-TSK-P49).
                checkout_update_expr += (
                    ", first_checked_out_at = if_not_exists(first_checked_out_at, :now)"
                )
                checkout_update_expr += " ADD checkout_count :one"
            try:
                _update_sequenced(ddb,
                    TableName=DYNAMODB_TABLE, Key=key,
                    UpdateExpression=checkout_update_expr,
                    ConditionExpression="active_agent_session <> :t OR attribute_not_exists(active_agent_session)",
                    ExpressionAttributeValues={
                        ":wk": {"S": "governed"},  # ENC-TSK-S47-0B
                        ":t": {"BOOL": True}, ":aid": _ser_s(agent_id),
                        ":checked_out": _ser_s("checked_out"),
                        ":now": _ser_s(now), ":note": _ser_s(checkout_note),
                        ":wsrc": _build_write_source(body),
                        ":zero": {"N": "0"}, ":one": {"N": "1"},
                        ":hentry": {"L": [history_entry]}, ":empty": {"L": []},
                    },
                )
            except ClientError as exc:
                if _is_conditional_check_failed(exc):
                    current_agent = item_data.get("active_agent_session_id", "unknown")
                    return _error(409, f"Task already checked out by '{current_agent}'.")
                raise
            return _response(200, {
                "success": True, "record_id": record_id,
                "checkout": True, "checkout_state": "checked_out",
                "active_agent_session_id": agent_id, "updated_at": now,
            })
        else:
            release_note = f"Agent session released{note_suffix}"
            release_agent = str(ws.get("provider", "")).strip() or str(
                item_data.get("active_agent_session_id", "")
            ).strip()
            history_entry = {"M": {
                "timestamp": _ser_s(now), "status": _ser_s("worklog"),
                "description": _ser_s(release_note),
            }}
            entries = [history_entry]
            # ENC-TSK-U28-0Q: who lifted the checkout of an ended session, and why. Only the checkout service has
            # checked that; from any other caller the text is ignored.
            audit = body.get("release_audit")
            if record_type == "task" and isinstance(audit, str) and audit.strip() and _is_checkout_service_writer(event):
                entries.insert(0, {"M": {
                    "timestamp": _ser_s(now), "status": _ser_s("worklog"),
                    "description": _ser_s(audit.strip()[:1000]),
                }})
            _update_sequenced(ddb,
                TableName=DYNAMODB_TABLE, Key=key,
                UpdateExpression=(
                    "SET write_kind = :wk, active_agent_session = :f, active_agent_session_id = :empty_s, "
                    "checkout_state = :checked_in, checked_in_by = :checkin_by, checked_in_at = :now, "
                    "updated_at = :now, last_update_note = :note, write_source = :wsrc, "
                    "sync_version = if_not_exists(sync_version, :zero) + :one, "
                    "history = list_append(if_not_exists(history, :empty_l), :hentry)"
                ),
                ExpressionAttributeValues={
                    ":wk": {"S": "governed"},
                    ":f": {"BOOL": False}, ":empty_s": _ser_s(""),
                    ":checked_in": _ser_s("checked_in"), ":checkin_by": _ser_s(release_agent),
                    ":now": _ser_s(now), ":note": _ser_s(release_note),
                    ":wsrc": _build_write_source(body),
                    ":zero": {"N": "0"}, ":one": {"N": "1"},
                    ":hentry": {"L": entries}, ":empty_l": {"L": []},
                },
            )
            return _response(200, {
                "success": True, "record_id": record_id,
                "checkout": False, "checkout_state": "checked_in", "updated_at": now,
            })

    # --- ENC-TSK-R28 (ENC-PLN-100 C2.3 / ruling A10): no-op write suppression ---
    # Runs AFTER every validator/gate above (nothing is masked) and BEFORE the
    # version_seq allocation + UpdateItem below. Flag-gated, default off.
    if (
        _optout_latch is None
        and _noop_suppression_enabled()
        and _is_suppressible_noop(
            field=field, value=value, raw_item=raw_item, item_data=item_data,
            record_type=record_type, body=body, if_match=_if_match,
        )
    ):
        _emit_noop_suppressed_metric(project_id, record_type, field)
        noop_result: Dict[str, Any] = {
            "success": True, "record_id": record_id,
            "field": field, "value": value,
            "updated_at": item_data.get("updated_at", ""),
            "sync_version": _current_rev,
            "no_op": True,
        }
        if warnings:
            noop_result["warnings"] = warnings
        return _response(200, noop_result)

    # --- Generic field update ---
    note_val = value if len(str(value)) <= 100 else str(value)[:100] + "..."
    note_text = f"Field '{field}' set to '{note_val}'{note_suffix}"
    if by_train:
        note_text += train_actor.suffix(body)

    # Enrich worklog with evidence details (ENC-FTR-022)
    transition_evidence = body.get("transition_evidence", {})
    if field == "status" and transition_evidence:
        evidence_parts = []
        if transition_evidence.get("commit_sha"):
            evidence_parts.append(f"commit: {transition_evidence['commit_sha'][:12]}")
        if transition_evidence.get("deployment_ref"):
            evidence_parts.append(f"deploy_ref: {transition_evidence['deployment_ref']}")
        if transition_evidence.get("deploy_evidence"):
            de = transition_evidence["deploy_evidence"]
            if isinstance(de, dict):
                # ENC-TSK-726: structured GH Actions Jobs API payload — summarise key fields
                de_summary = (
                    f"job_id={de.get('id')}, run_id={de.get('run_id')}, "
                    f"sha={str(de.get('head_sha', ''))[:12]}, conclusion={de.get('conclusion')}"
                )
            else:
                de_summary = str(de)[:80]
            evidence_parts.append(f"deploy_evidence: {de_summary}")
        if transition_evidence.get("live_validation_evidence"):
            evidence_parts.append(f"live_validation: {transition_evidence['live_validation_evidence'][:80]}")
        if transition_evidence.get("merge_evidence"):
            me = transition_evidence["merge_evidence"]
            me_str = json.dumps(me, separators=(",", ":")) if isinstance(me, dict) else str(me)
            evidence_parts.append(f"merge: {me_str[:80]}")
        if transition_evidence.get("revert_reason"):
            evidence_parts.append(f"revert: {transition_evidence['revert_reason'][:80]}")
        if evidence_parts:
            note_text += f" [evidence: {', '.join(evidence_parts)}]"

    history_entry = {"M": {
        "timestamp": _ser_s(now), "status": _ser_s("worklog"),
        "description": _ser_s(note_text),
    }}

    # ENC-TSK-H86 (T5): an EXPLICIT human/agent tracker.set of auto_walk_opt_out records a governed
    # [ARC-WALKER][OPT-OUT-SET|OPT-OUT-CLEAR] history marker (parallel to the H83 auto-latch entry)
    # so the read-only arc_walk_metrics probe can count latch/clear events from record history.
    _optout_explicit: Optional[bool] = None
    if field == "auto_walk_opt_out":
        _optout_explicit = _coerce_bool(value)
        _optout_actor = str(_normalize_write_source(body, claims).get("provider", "")).strip()
        history_entry = _opt_out_state_history_entry(now, _optout_explicit, _optout_actor)

    # Build extra SET clauses for evidence fields (ENC-FTR-022)
    extra_sets = []
    extra_vals = {}
    if field == "status" and transition_evidence:
        if transition_evidence.get("commit_sha"):
            extra_sets.append("commit_sha = :commit_sha")
            extra_vals[":commit_sha"] = {"S": transition_evidence["commit_sha"].strip().lower()}
        if transition_evidence.get("deployment_ref"):
            extra_sets.append("deployment_ref = :deploy_ref")
            extra_vals[":deploy_ref"] = {"S": transition_evidence["deployment_ref"].strip()}
        if transition_evidence.get("deploy_evidence"):
            extra_sets.append("deploy_evidence = :deploy_ev")
            de = transition_evidence["deploy_evidence"]
            # ENC-TSK-726: store as JSON string for DynamoDB S compatibility (dict payload)
            de_val = json.dumps(de, separators=(",", ":")) if isinstance(de, dict) else str(de).strip()
            extra_vals[":deploy_ev"] = {"S": de_val}
        if transition_evidence.get("live_validation_evidence"):
            extra_sets.append("live_validation_evidence = :live_val_ev")
            extra_vals[":live_val_ev"] = {"S": transition_evidence["live_validation_evidence"].strip()}
        if transition_evidence.get("merge_evidence"):
            extra_sets.append("merge_evidence = :merge_ev")
            me = transition_evidence["merge_evidence"]
            # ENC-ISS-097: merge_evidence may be a dict (checkout service) or a string (direct PATCH)
            extra_vals[":merge_ev"] = {"S": json.dumps(me, separators=(",", ":")) if isinstance(me, dict) else str(me).strip()}
        if transition_evidence.get("external_deploy_evidence"):
            extra_sets.append("external_deploy_evidence = :external_deploy_ev")
            ede = transition_evidence["external_deploy_evidence"]
            extra_vals[":external_deploy_ev"] = {
                "S": json.dumps(ede, separators=(",", ":")) if isinstance(ede, dict) else str(ede).strip()
            }
        if transition_evidence.get("documentation_evidence"):
            extra_sets.append("documentation_evidence = :documentation_ev")
            docs = transition_evidence["documentation_evidence"]
            extra_vals[":documentation_ev"] = {
                "S": json.dumps(docs, separators=(",", ":")) if isinstance(docs, list) else str(docs).strip()
            }

    update_expr = (
        "SET #fld = :val, updated_at = :now, last_update_note = :note, "
        "write_source = :wsrc, "
        "sync_version = if_not_exists(sync_version, :zero) + :one, "
        "history = list_append(if_not_exists(history, :empty), :hentry)"
    )
    if extra_sets:
        update_expr += ", " + ", ".join(extra_sets)

    # ENC-FTR-111 / ENC-TSK-H83: apply the auto_walk_opt_out latch (set true + Artifact-Genesis
    # history entry) atomically with the human non-forward transition of an issue/feature/plan.
    _hentry_list = [history_entry]
    if _optout_latch is not None:
        update_expr += ", auto_walk_opt_out = :optout"
        _hentry_list.append(_opt_out_latch_history_entry(
            now, _optout_latch["by"], _optout_latch["from"],
            _optout_latch["to"], _optout_latch["reason"],
        ))

    # ENC-TSK-M92/M79: stamp version_seq/feed_scope so the write re-surfaces in
    # the feed-delta projection. The vseq clause is a SET assignment and MUST be
    # spliced BEFORE any ADD clause — SET assignments appended after
    # " ADD closed_count :one" are invalid UpdateExpression syntax (ENC-TSK-P49:
    # every governed task close failed on exactly that ordering).
    # ENC-TSK-S96-0A (ENC-PLN-108 W1.1): stamp closed_at when this PATCH is the
    # write that lands a task at closed. Inside SET, before the ADD (ENC-TSK-P49).
    _patch_is_task_close = (
        field == "status" and record_type == "task"
        and str(value).strip().lower() == "closed"
    )
    _patch_cl_vals: Dict[str, Dict[str, str]] = {}
    if _patch_is_task_close:
        _patch_cl_expr, _patch_cl_vals = _closed_at_set_parts(now)
        update_expr += _patch_cl_expr

    vseq_expr, vseq_vals = _version_seq_update_parts()
    update_expr += vseq_expr

    # ENC-TSK-F41 / DOC-546B896390EA §5: atomically increment closed_count on
    # every task->closed transition. The ADD action is appended to the same
    # UpdateExpression as the status SET, so the counter and the state transition
    # commit as a single atomic DynamoDB operation. ADD treats a missing
    # attribute as 0, which preserves pre-FTR-076-v2 records and keeps the
    # fail-closed DESIGNS gate semantic (closed_count>=1 required).
    if _patch_is_task_close:
        update_expr += " ADD closed_count :one"

    attr_values = {
        ":val": _ser_value(value), ":now": _ser_s(now),
        ":note": _ser_s(note_text), ":wsrc": _build_write_source(body),
        ":zero": {"N": "0"}, ":one": {"N": "1"},
        ":hentry": {"L": _hentry_list}, ":empty": {"L": []},
    }
    if _optout_latch is not None:
        attr_values[":optout"] = {"BOOL": True}
    attr_values.update(extra_vals)
    attr_values.update(vseq_vals)
    attr_values.update(_patch_cl_vals)

    # ENC-TSK-L47: when the caller presented If-Match, guard the commit itself
    # (not just the pre-check above) against a write that landed in between —
    # mirrors the existing sync_version CAS pattern used by _handle_pwa_action.
    update_kwargs: Dict[str, Any] = {
        "TableName": DYNAMODB_TABLE, "Key": key,
        "UpdateExpression": update_expr,
        "ExpressionAttributeNames": {"#fld": field},
        "ExpressionAttributeValues": attr_values,
    }
    if _if_match is not None:
        update_kwargs["ConditionExpression"] = "sync_version = :if_match_expected"
        attr_values[":if_match_expected"] = {"N": str(_current_rev)}

    # ENC-TSK-S28-0D: the committed receipt is fixed BEFORE the write so the audit item and the
    # idempotency marker (same transaction) carry its hash / exact body. Post-commit hooks below
    # (arc-walk) only add fields to the first response; they are not part of the stored receipt.
    result: Dict[str, Any] = {
        "success": True, "record_id": record_id,
        "field": field, "value": value, "updated_at": now,
        "sync_version": _current_rev + 1,
    }
    if warnings:
        result["warnings"] = warnings

    # ENC-ISS-441 / ENC-TSK-J96: record reached its final lifecycle state — nudge the
    # acting session toward retirement (additive-only envelope field).
    if field == "status" and _is_terminal_transition(record_type, value):
        result["retirement_prompt"] = RETIREMENT_PROMPT

    _s28_receipt = json.dumps(result, default=str)
    _s28_rhash = _s28_receipt_hash(_s28_receipt)
    _s28_ops: List[Dict] = [{"Update": dict(update_kwargs)}]
    _s28_ops.append(_s28_audit_put(
        DYNAMODB_TABLE, "update", project_id, record_id, 200, _s28_rhash,
        str(_normalize_write_source(body, claims).get("provider") or ""),
    ))
    if _s28_key_val:
        _s28_ops.append(_s28_marker_put(
            DYNAMODB_TABLE, project_id, _s28_key_val, record_id, "update", 200, _s28_receipt, _s28_rhash))

    try:
        _wf_before_commit()
        _s28_commit(DYNAMODB_TABLE, _s28_ops)
    except ClientError as exc:
        _codes = _s28_txn_codes(exc)
        _failed = {i for i, c in enumerate(_codes or []) if c == "ConditionalCheckFailed"}
        if _s28_key_val and (len(_s28_ops) - 1) in _failed:  # marker lost a race: same key already committed
            _stored = _s28_idem_lookup(DYNAMODB_TABLE, project_id, _s28_key_val)
            if _stored is not None:
                return _s28_replay_response(_stored)
        if 0 in _failed and _if_match is not None:
            try:
                _refreshed_raw = _get_record_raw(project_id, record_type, record_id)
                _refreshed = _deser_item(_refreshed_raw) if _refreshed_raw else item_data
            except Exception:  # noqa: BLE001
                _refreshed = item_data
            return _error(
                409,
                "Record was modified concurrently: If-Match revision is no longer current.",
                code="REVISION_CONFLICT",
                field=field,
                record_id=record_id,
                record_type=record_type,
                expected_revision=_if_match,
                current_revision=_refreshed.get("sync_version"),
                current=_refreshed,
            )
        logger.error("atomic update commit failed: %s", exc)
        return _error(500, "Database write failed.")
    except Exception as exc:
        logger.error("atomic update commit failed: %s", exc)
        return _error(500, "Database write failed.")

    # ENC-TSK-L07 (B63 AC-7 / B65 AC-5/AC-7): mirror newly-added related_*_ids onto
    # each target's reverse field so the primary write's relation is bidirectional.
    if field in _RELATION_ID_FIELDS:
        try:
            _apply_reverse_relation_edges(
                project_id, record_type, record_id, field,
                item_data.get(field) or [], value,
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("[ENC-TSK-L07] reverse edge propagation failed (non-fatal): %s", exc)

    # ENC-FTR-111 / ENC-TSK-H83: emit the Artifact-Genesis telemetry event after the latch commits.
    if _optout_latch is not None:
        _emit_opt_out_latch_event(
            project_id, record_type, record_id,
            _optout_latch["from"], _optout_latch["to"], _optout_latch["reason"], _optout_latch["by"],
        )

    # ENC-TSK-H86 (T5) / ENC-FTR-111 AC-6: emit the opt_out latch-or-clear telemetry event after an
    # EXPLICIT tracker.set of auto_walk_opt_out commits, so both states reach the ENC-TSK-B66 dashboard.
    if _optout_explicit is not None:
        _emit_opt_out_state_event(
            project_id, record_type, record_id, _optout_explicit,
            str(_normalize_write_source(body, claims).get("provider", "")).strip(),
        )

    # ENC-TSK-H85 / ENC-FTR-111 Phase 1: after a successful FORWARD task status advance, hand off to
    # the Universal Arc-Walker to walk forward across the mechanical gates in the same invocation
    # (DOC-078C57FC1BE6 §6.1). Behind its own independent flag; wrapped so a walk failure NEVER
    # affects the agent's already-committed advance (the walk is a pure optimization on top of it).
    # ENC-TSK-V49: not after a move by the train actor, which reaches no deploy state (ruling A-4).
    if (record_type == "task" and field == "status" and not is_revert and not by_train
            and _arc_walker_enabled()):
        try:
            arc_walk = _arc_walk_after_advance(project_id, record_id, item_data, new_lower)
            if arc_walk and arc_walk.get("walked"):
                result["arc_walk"] = arc_walk
            elif arc_walk:
                # Surface the halt reason too (observability) without implying any advance happened.
                result["arc_walk"] = arc_walk
        except Exception as exc:  # noqa: BLE001
            logger.error("[H85] arc-walk post-advance hook failed (non-fatal): %s", exc)

    return _response(200, result)


def _handle_pwa_action(project_id: str, record_type: str, record_id: str, body: Dict, action: str,
                       claims: Optional[Dict] = None) -> Dict:
    """Handle legacy PWA mutations: close, note, reopen.

    ENC-TSK-U28-0I, U28-0P: close and reopen of a task are for a signed-in person only (_is_person). This route runs
    no gate of the task lifecycle, so for the internal key it was a way around all of them.
    """
    if action not in ("close", "note", "reopen", "worklog"):
        return _error(400, "Field 'action' must be 'close', 'note', 'reopen', or 'worklog'.")

    if record_type == "task" and action in ("close", "reopen") and not _is_person(claims):
        return _error(
            403,
            f"Action '{action}' on a task needs a signed-in person. An agent moves a task with "
            "checkout.advance (POST /api/v1/checkout/{project}/task/{task_id}/advance).",
            code="CHECKOUT_SERVICE_REQUIRED",
            field="action",
            record_id=record_id,
            record_type=record_type,
        )

    note_text = body.get("note", "")
    if action in ("note", "worklog"):
        if not note_text or not str(note_text).strip():
            return _error(400, "Field 'note' is required and must not be empty.")
        note_text = str(note_text).strip()
        if len(note_text) > MAX_NOTE_LENGTH:
            return _error(400, f"Note exceeds maximum length of {MAX_NOTE_LENGTH} characters.")

    try:
        existing = _get_record_full(project_id, record_type, record_id)
    except Exception:
        return _error(500, "Database read failed. Please try again.")

    if existing is None:
        return _error(404, f"Record not found: {record_id}")

    current_version = existing.get("sync_version", 0)
    ddb = _get_ddb()
    key = _build_key(project_id, record_type, record_id)

    try:
        if action == "close":
            current_status = existing.get("status", "")
            closed_status = _CLOSED_STATUS[record_type]
            if current_status == closed_status:
                return _response(200, {
                    "success": True, "action": "close", "record_id": record_id,
                    "updated_status": closed_status,
                    "updated_at": existing.get("updated_at") or _now_z(),
                })
            now = _now_z()
            description = "Closed via Enceladus PWA"
            history_entry = {"M": {
                "timestamp": {"S": now}, "status": {"S": "close_audit"},
                "description": {"S": description},
                "agent_details": {"S": "Enceladus PWA (human user)"},
                "closed_time": {"S": now},
            }}
            # ENC-TSK-F41 / DOC-546B896390EA §5: when this legacy PWA close path
            # lands a task record at closed_status, increment closed_count atomically
            # with the status SET. Non-task record types (features/issues) do not
            # carry a closed_count field; restrict the ADD to tasks.
            pwa_close_update_expr = (
                "SET #status = :status, updated_at = :ts, last_update_note = :note, "
                "sync_version = sync_version + :one, "
                "#history = list_append(#history, :entry)"
            )
            # ENC-TSK-M92: stamp version_seq/feed_scope so this gamma-native PWA
            # write re-surfaces in the feed-delta projection (version-seq-index
            # GSI) — same idiom as _handle_log (M79) and the generic PATCH path.
            # The vseq clause MUST stay inside SET, spliced BEFORE any ADD clause.
            # ENC-TSK-S96-0A (W1.1): stamp closed_at on this legacy PWA close too,
            # inside SET and before the ADD (ENC-TSK-P49).
            _pwa_cl_vals: Dict[str, Dict[str, str]] = {}
            if record_type == "task" and closed_status == "closed":
                _pwa_cl_expr, _pwa_cl_vals = _closed_at_set_parts(now)
                pwa_close_update_expr += _pwa_cl_expr
            _vseq_expr, _vseq_vals = _version_seq_update_parts()
            pwa_close_update_expr += _vseq_expr
            if record_type == "task" and closed_status == "closed":
                pwa_close_update_expr += " ADD closed_count :one"
            _pwa_close_vals = {
                ":status": {"S": closed_status}, ":ts": {"S": now},
                ":note": {"S": description}, ":one": {"N": "1"},
                ":entry": {"L": [history_entry]},
                ":expected": {"N": str(current_version)},
            }
            _pwa_close_vals.update(_vseq_vals)
            _pwa_close_vals.update(_pwa_cl_vals)
            ddb.update_item(
                TableName=DYNAMODB_TABLE, Key=key,
                UpdateExpression=pwa_close_update_expr,
                ConditionExpression="sync_version = :expected",
                ExpressionAttributeNames={"#status": "status", "#history": "history"},
                ExpressionAttributeValues=_pwa_close_vals,
            )
            return _response(200, {
                "success": True, "action": "close", "record_id": record_id,
                "updated_status": closed_status, "updated_at": now,
            })

        elif action == "reopen":
            current_status = existing.get("status", "")
            closed_status = _CLOSED_STATUS[record_type]
            default_status = _DEFAULT_STATUS[record_type]
            if current_status == default_status:
                return _response(200, {
                    "success": True, "action": "reopen", "record_id": record_id,
                    "updated_status": default_status,
                    "updated_at": existing.get("updated_at") or _now_z(),
                })
            if current_status != closed_status:
                return _error(400, f"Cannot reopen: record status is '{current_status}', not '{closed_status}'.")
            now = _now_z()
            description = "Reopened via Enceladus PWA"
            history_entry = {"M": {
                "timestamp": {"S": now}, "status": {"S": "reopened"},
                "description": {"S": description},
            }}
            # ENC-TSK-M92: stamp version_seq/feed_scope so the reopen re-surfaces
            # in the feed-delta projection (version-seq-index GSI).
            _vseq_expr, _vseq_vals = _version_seq_update_parts()
            _reopen_vals = {
                ":new_status": {"S": default_status}, ":ts": {"S": now},
                ":note": {"S": description}, ":one": {"N": "1"},
                ":entry": {"L": [history_entry]},
                ":expected": {"N": str(current_version)},
                ":closed_val": {"S": closed_status},
            }
            _reopen_vals.update(_vseq_vals)
            ddb.update_item(
                TableName=DYNAMODB_TABLE, Key=key,
                UpdateExpression=(
                    "SET #status = :new_status, updated_at = :ts, last_update_note = :note, "
                    "sync_version = sync_version + :one, "
                    "#history = list_append(#history, :entry)"
                    + _vseq_expr
                ),
                ConditionExpression="sync_version = :expected AND #status = :closed_val",
                ExpressionAttributeNames={"#status": "status", "#history": "history"},
                ExpressionAttributeValues=_reopen_vals,
            )
            _emit_reopen_event(project_id, record_type, record_id, closed_status, default_status, now)
            return _response(200, {
                "success": True, "action": "reopen", "record_id": record_id,
                "updated_status": default_status, "updated_at": now,
            })

        elif action == "worklog":
            # ENC-TSK-841: Post note directly as a worklog history entry
            # (used by PWA "Submit + Close") instead of storing as pending update.
            now = _now_z()
            history_entry = {"M": {
                "timestamp": {"S": now}, "status": {"S": "worklog"},
                "description": {"S": f"[USER] {note_text}"},
            }}
            # ENC-TSK-M92: THE load-bearing fix. This is the branch io's L83 note
            # traversed (the `[USER] ` prefix is produced only here) — it landed
            # but never published because version_seq/feed_scope were not stamped,
            # pinning /api/v1/feed/delta at 622. Stamp them so the append surfaces
            # in the version-seq-index GSI, exactly as _handle_log/M79 does.
            _vseq_expr, _vseq_vals = _version_seq_update_parts()
            _worklog_vals = {
                ":note": {"S": note_text}, ":ts": {"S": now},
                ":one": {"N": "1"}, ":entry": {"L": [history_entry]},
                ":expected": {"N": str(current_version)},
            }
            _worklog_vals.update(_vseq_vals)
            ddb.update_item(
                TableName=DYNAMODB_TABLE, Key=key,
                UpdateExpression=(
                    "SET updated_at = :ts, last_update_note = :note, "
                    "sync_version = sync_version + :one, "
                    "#history = list_append(#history, :entry)"
                    + _vseq_expr
                ),
                ConditionExpression="sync_version = :expected",
                ExpressionAttributeNames={"#history": "history"},
                ExpressionAttributeValues=_worklog_vals,
            )
            return _response(200, {
                "success": True, "action": "worklog", "record_id": record_id,
                "updated_at": now,
            })

        else:  # note
            now = _now_z()
            # ENC-TSK-M92: stamp version_seq/feed_scope so a PWA "note" write
            # re-surfaces in the feed-delta projection (version-seq-index GSI).
            _vseq_expr, _vseq_vals = _version_seq_update_parts()
            _note_vals = {
                ":note": {"S": note_text}, ":ts": {"S": now},
                ":one": {"N": "1"}, ":expected": {"N": str(current_version)},
            }
            _note_vals.update(_vseq_vals)
            ddb.update_item(
                TableName=DYNAMODB_TABLE, Key=key,
                UpdateExpression=(
                    "SET #update = :note, updated_at = :ts, "
                    "sync_version = sync_version + :one"
                    + _vseq_expr
                ),
                ConditionExpression="sync_version = :expected",
                ExpressionAttributeNames={"#update": "update"},
                ExpressionAttributeValues=_note_vals,
            )
            return _response(200, {
                "success": True, "action": "note", "record_id": record_id,
                "updated_at": now,
            })

    except ValueError as exc:
        return _error(409, str(exc))
    except ClientError as exc:
        if _is_conditional_check_failed(exc):
            return _error(409, "Record was modified concurrently. Please refresh and try again.")
        logger.error("mutation failed: %s", exc)
        return _error(500, "Database write failed. Please try again.")
    except Exception as exc:
        logger.error("mutation failed: %s", exc)
        return _error(500, "Database write failed. Please try again.")


def _mirror_worklog_to_session(
    session_id: str,
    record_type: str,
    record_id: str,
    description: str,
    timestamp: str,
) -> None:
    """Mirror a worklog entry onto the acting session's own SES record
    (ENC-TSK-L35: session detail + worklog mirroring, B67 PWA2.0).

    Whenever a session (write_source.provider is a minted ENC-SES id) appends
    a worklog entry to ANY record via ``_handle_log`` — the single shared
    ``/{project}/{type}/{id}/log`` endpoint for every record type (task,
    issue, feature, lesson, plan, generation) — a copy of that same entry is
    also appended onto the session's own ``history`` list in
    AGENT_SESSIONS_TABLE, keyed by ``session_id``. The mirrored description is
    prefixed with the source record so the SES worklog reads as a session
    activity feed across every record it touched.

    Best-effort and NON-blocking by contract, matching ``_touch_session_activity``:
    a missing/retired session, or any DynamoDB error, is logged and swallowed —
    mirroring must never fail the primary worklog append it rides on. Does NOT
    depend on the SCI gate outcome (mirroring is opportunistic bookkeeping, not
    an authorization decision) and applies equally to grandfathered sessions
    and checkout-service-forwarded requests.
    """
    session_id = str(session_id or "").strip()
    if not _AGENT_SESSION_ID_RE.match(session_id):
        return
    mirrored_entry = {"M": {
        "timestamp": _ser_s(timestamp),
        "status": _ser_s("worklog"),
        "description": _ser_s(f"[{record_type}:{record_id}] {description}"),
        "source_record_type": _ser_s(record_type),
        "source_record_id": _ser_s(record_id),
    }}
    try:
        _get_ddb().update_item(
            TableName=AGENT_SESSIONS_TABLE,
            Key={"session_id": {"S": session_id}},
            UpdateExpression=(
                "SET history = list_append(if_not_exists(history, :empty), :hentry)"
            ),
            ConditionExpression="attribute_exists(session_id)",
            ExpressionAttributeValues={
                ":hentry": {"L": [mirrored_entry]},
                ":empty": {"L": []},
            },
        )
    except Exception as exc:  # noqa: BLE001 — mirroring is best-effort by contract
        if _is_conditional_check_failed(exc):
            logger.info(
                "[INFO] Worklog mirror skipped for %s (session not found)", session_id,
            )
        else:
            logger.warning(
                "[ERROR] Worklog mirror to session %s failed (continuing): %s",
                session_id, exc,
            )


def _handle_log(
    project_id: str,
    record_type: str,
    record_id: str,
    body: Dict,
    event: Optional[Dict] = None,
) -> Dict:
    """POST /{project}/{type}/{id}/log — append worklog entry to history."""
    description = body.get("description", "").strip()
    if not description:
        return _error(400, "Field 'description' is required.")
    _train_refused = _train_actor_name_refusal(body, event, record_id, allowed=record_type == "task")
    if _train_refused:
        return _train_refused
    by_train = train_actor.claims_to_be(body)
    _normalize_write_source(body)

    # ENC-ISS-441 / ENC-TSK-J93: SCI enforcement gate — agent-origin worklog
    # appends (write_source.provider is a minted ENC-SES id) require a valid
    # Session Claim ID. Checkout-service /log forwarding is exempt (gate runs
    # at that edge); non-agent providers pass through unchanged.
    _sci_err = _sci_gate_for_request(body, event)
    if _sci_err:
        return _sci_err

    ddb = _get_ddb()
    key = _build_key(project_id, record_type, record_id)

    # Verify record exists
    try:
        raw_item = _get_record_raw(project_id, record_type, record_id)
    except Exception as exc:
        logger.error("get_item failed: %s", exc)
        return _error(500, "Database read failed.")

    if raw_item is None:
        return _error(404, f"Record not found: {record_id}")

    # Session ownership enforcement
    # ENC-FTR-037: worklog appends on tasks ALWAYS require an active checkout.
    item_data = _deser_item(raw_item)
    ws = _normalize_write_source(body)
    current_session = item_data.get("active_agent_session", False)
    current_session_id = str(item_data.get("active_agent_session_id", "")).strip()
    provider = str(ws.get("provider", "")).strip()
    if by_train:  # ENC-TSK-V49: a line on a task of a train, also when no session holds the task any more
        try:
            _train_refused = train_actor.log_refusal(ddb, CHECKOUT_TOKENS_TABLE, body, project_id, record_id)
        except train_actor.TrainReadFailed:
            return _train_read_error()
        if _train_refused:
            return _train_actor_error(_train_refused, record_id)
        description += train_actor.suffix(body)
    elif record_type == "task":
        if not current_session or not current_session_id:
            return _error(
                409,
                "Task must be checked out to append worklog. "
                "Use the append_worklog MCP tool (via checkout service) or "
                "POST /api/v1/checkout/{project}/task/{task_id}/log.",
            )
        if not provider:
            return _error(
                400,
                f"Task is checked out by '{current_session_id}'. "
                "write_source.provider is required.",
            )
        if current_session_id != provider:
            return _error(409, f"Task is checked out by '{current_session_id}'. Cannot modify as '{provider}'.")
    elif current_session and current_session_id:
        # Non-task records: preserve existing ownership check
        if not provider:
            return _error(
                400,
                f"Record is checked out by '{current_session_id}'. "
                "write_source.provider is required for modifications.",
            )
        if current_session_id != provider:
            return _error(409, f"Record is checked out by '{current_session_id}'. Cannot modify.")

    now = _now_z()
    history_entry = {"M": {
        "timestamp": _ser_s(now), "status": _ser_s("worklog"),
        "description": _ser_s(description),
    }}

    update_expr = (
        "SET updated_at = :now, last_update_note = :note, "
        "write_source = :wsrc, "
        "sync_version = if_not_exists(sync_version, :zero) + :one, "
        "history = list_append(if_not_exists(history, :empty), :hentry)"
    )
    attr_values = {
        ":now": _ser_s(now), ":note": _ser_s(description),
        ":wsrc": _build_write_source(body),
        ":zero": {"N": "0"}, ":one": {"N": "1"},
        ":hentry": {"L": [history_entry]}, ":empty": {"L": []},
    }

    # ENC-TSK-M79: a pure worklog append must also stamp version_seq/feed_scope
    # so the record re-surfaces in the feed delta projection (version-seq-index
    # GSI) — mirrors the generic single-field PATCH path's idiom exactly.
    vseq_expr, vseq_vals = _version_seq_update_parts()
    update_expr += vseq_expr
    attr_values.update(vseq_vals)

    try:
        ddb.update_item(
            TableName=DYNAMODB_TABLE, Key=key,
            UpdateExpression=update_expr,
            ExpressionAttributeValues=attr_values,
        )
    except Exception as exc:
        logger.error("update_item (log) failed: %s", exc)
        return _error(500, "Database write failed.")

    # ENC-TSK-L35: mirror this worklog entry onto the acting session's own
    # SES record (best-effort; never fails the primary append above).
    _mirror_worklog_to_session(provider, record_type, record_id, description, now)

    return _response(200, {"success": True, "record_id": record_id, "updated_at": now})


def _handle_lesson_extend(project_id: str, record_id: str, body: Dict) -> Dict:
    """POST /{project}/lesson/{id}/extend — append-only extension to a lesson (ENC-FTR-052).

    Adds a contextualization entry to the extensions array without modifying
    the original observation. Optionally appends new evidence IDs to evidence_chain.
    Increments lesson_version.
    """
    if not ENABLE_LESSON_PRIMITIVE:
        return _error(400, "Lesson records are disabled. Set ENABLE_LESSON_PRIMITIVE=true to enable.")

    content = str(body.get("content") or "").strip()
    if not content:
        return _error(400, "Field 'content' is required for lesson extension.")

    author = str(body.get("author") or body.get("write_source", {}).get("provider", "")).strip()
    if not author:
        return _error(400, "Field 'author' (or write_source.provider) is required.")

    new_evidence_ids = body.get("evidence_ids") or []
    if new_evidence_ids and not isinstance(new_evidence_ids, list):
        return _error(400, "evidence_ids must be an array of tracker record IDs.")

    # ENC-FTR-054: Optional pillar_scores update triggers score recomputation
    updated_pillar_scores = None
    raw_ps = body.get("pillar_scores")
    if raw_ps:
        updated_pillar_scores, ps_err = _validate_pillar_scores(raw_ps, "lesson")
        if ps_err:
            return ps_err

    _normalize_write_source(body)
    ddb = _get_ddb()
    key = _build_key(project_id, "lesson", record_id)

    # Verify record exists and is a lesson
    try:
        raw_item = _get_record_raw(project_id, "lesson", record_id)
    except Exception as exc:
        logger.error("get_item failed: %s", exc)
        return _error(500, "Database read failed.")
    if raw_item is None:
        return _error(404, f"Lesson not found: {record_id}")

    now = _now_z()
    extension_entry = {"M": {
        "timestamp": _ser_s(now),
        "author": _ser_s(author),
        "content": _ser_s(content),
    }}
    if new_evidence_ids:
        extension_entry["M"]["evidence_ids"] = {"L": [_ser_s(eid.strip()) for eid in new_evidence_ids if eid.strip()]}

    history_entry = {"M": {
        "timestamp": _ser_s(now), "status": _ser_s("worklog"),
        "description": _ser_s(f"Extension added by {author}: {content[:100]}{'...' if len(content) > 100 else ''}"),
    }}

    # Build update expression: always append extension + history, optionally append evidence
    update_parts = [
        "SET write_kind = :wk",  # ENC-TSK-S47-0B
        "updated_at = :now",
        "last_update_note = :note",
        "write_source = :wsrc",
        "sync_version = if_not_exists(sync_version, :zero) + :one",
        "lesson_version = if_not_exists(lesson_version, :zero) + :one",
        "extensions = list_append(if_not_exists(extensions, :empty), :ext)",
        "history = list_append(if_not_exists(history, :empty), :hentry)",
    ]
    expr_values = {
        ":wk": {"S": "governed"},
        ":now": _ser_s(now),
        ":note": _ser_s(f"Extension by {author}"),
        ":wsrc": _build_write_source(body),
        ":zero": {"N": "0"}, ":one": {"N": "1"},
        ":ext": {"L": [extension_entry]},
        ":hentry": {"L": [history_entry]},
        ":empty": {"L": []},
    }

    if new_evidence_ids:
        update_parts.append("evidence_chain = list_append(if_not_exists(evidence_chain, :empty), :new_ev)")
        expr_values[":new_ev"] = {"L": [_ser_s(eid.strip()) for eid in new_evidence_ids if eid.strip()]}

    # ENC-FTR-054: Recompute scores if pillar_scores updated. ENC-TSK-H47 / B63 Phase 2B: when the
    # Scoring Service is ON, defer the recomputation to the async service — store the new
    # pillar_scores and reset scoring_status='pending'; the SNS publish below (after the write
    # succeeds) re-scores. When OFF (rollback), recompute inline exactly as before.
    _scoring_deferred = False
    if updated_pillar_scores:
        update_parts.append("pillar_scores = :ps")
        expr_values[":ps"] = {"M": {k: {"N": str(v)} for k, v in updated_pillar_scores.items()}}
        if _scoring_service_enabled():
            update_parts.append("scoring_status = :pending")
            expr_values[":pending"] = {"S": "pending"}
            _scoring_deferred = True
        else:
            new_composite = _compute_lesson_pillar_composite(updated_pillar_scores)
            new_resonance = _compute_resonance_score(updated_pillar_scores)
            update_parts.append("resonance_score = :rs")
            update_parts.append("pillar_composite = :pc")
            update_parts.append("scoring_status = :scored")
            expr_values[":rs"] = {"N": str(new_resonance)}
            expr_values[":pc"] = {"N": str(new_composite)}
            expr_values[":scored"] = {"S": "scored"}

    try:
        _update_sequenced(ddb,
            TableName=DYNAMODB_TABLE, Key=key,
            UpdateExpression=", ".join(update_parts),
            ExpressionAttributeValues=expr_values,
        )
    except Exception as exc:
        logger.error("update_item (lesson extend) failed: %s", exc)
        return _error(500, "Database write failed.")

    # ENC-TSK-H47 / B63 Phase 2B: if scoring was deferred (flag ON + pillar_scores changed), the
    # lesson is now scoring_status='pending'; kick off the async Scoring Service. Best-effort —
    # the write already succeeded and is the source of truth.
    if _scoring_deferred and updated_pillar_scores:
        _publish_lesson_scoring_request(
            project_id, key["record_id"]["S"], record_id.upper(), updated_pillar_scores
        )

    return _response(200, {
        "success": True, "record_id": record_id, "updated_at": now,
        "evidence_ids_appended": len(new_evidence_ids) if new_evidence_ids else 0,
    })


def _handle_checkout(
    project_id: str,
    record_type: str,
    record_id: str,
    body: Dict,
    event: Optional[Dict] = None,
    claims: Optional[Dict] = None,
) -> Dict:
    """POST /{project}/{type}/{id}/checkout — session checkout."""
    body["field"] = "active_agent_session"
    body["value"] = True
    # ENC-TSK-J93: pass event through so the SCI gate can honor the
    # X-Checkout-Service-Key exemption on the ENC-FTR-037 checkout chain.
    return _handle_update_field(project_id, record_type, record_id, body, event=event, claims=claims)


def _handle_release(
    project_id: str,
    record_type: str,
    record_id: str,
    body: Dict,
    event: Optional[Dict] = None,
    claims: Optional[Dict] = None,
) -> Dict:
    """DELETE /{project}/{type}/{id}/checkout — session release."""
    body["field"] = "active_agent_session"
    body["value"] = False
    return _handle_update_field(project_id, record_type, record_id, body, event=event, claims=claims)


def _handle_acceptance_evidence(project_id: str, record_type: str, record_id: str, body: Dict) -> Dict:
    """POST /{project}/{type}/{id}/acceptance-evidence — set evidence on acceptance criterion."""
    criterion_index = body.get("criterion_index")
    evidence_text = body.get("evidence", "").strip()
    evidence_acceptance = body.get("evidence_acceptance", False)

    if criterion_index is None:
        return _error(400, "Field 'criterion_index' is required.")
    try:
        criterion_index = int(criterion_index)
    except (ValueError, TypeError):
        return _error(400, "Field 'criterion_index' must be an integer.")

    if evidence_acceptance and not evidence_text:
        return _error(400, "Cannot set evidence_acceptance=true without providing evidence text.")

    # ENC-ISS-895 / ENC-TSK-S28-0D: a live idempotency marker returns the stored receipt byte-identical.
    _s28_key_val = _s28_idem_key(body)
    if _s28_key_val:
        _s28_stored = _s28_idem_lookup(DYNAMODB_TABLE, project_id, _s28_key_val)
        if _s28_stored is not None:
            return _s28_replay_response(_s28_stored)

    key = _build_key(project_id, record_type, record_id)

    # Fetch the record
    try:
        raw_item = _get_record_raw(project_id, record_type, record_id)
    except Exception as exc:
        logger.error("get_item failed: %s", exc)
        return _error(500, "Database read failed.")

    if raw_item is None:
        return _error(404, f"Record not found: {record_id}")

    item_data = _deser_item(raw_item)

    if item_data.get("record_type") not in ("feature", "task"):
        return _error(400, f"acceptance-evidence only applies to features and tasks. This is a {item_data.get('record_type')}.")

    # ENC-TSK-I07 (Dedup P3): evidence freeze. A superseded record's accepted
    # acceptance-evidence is preserved-on-B and immutable (DOC-DF651F07D5C2 §7).
    # This also enforces the evidence-orphan invariant: B cannot gain evidence
    # after being collapsed into the canonical. Un-supersede first to edit again.
    if item_data.get("status") == "superseded":
        return _error(409,
            f"Record '{record_id}' is superseded (evidence frozen). "
            "Acceptance evidence is immutable on a superseded record; un-supersede first.")

    ac_list = item_data.get("acceptance_criteria", [])
    if not ac_list:
        return _error(400, f"Record '{record_id}' has no acceptance_criteria.")

    if criterion_index < 0 or criterion_index >= len(ac_list):
        return _error(400,
            f"criterion_index {criterion_index} out of range. "
            f"Record has {len(ac_list)} criteria (indices 0-{len(ac_list) - 1}).")

    # Get description from existing criterion
    raw_ac = raw_item.get("acceptance_criteria", {}).get("L", [])
    ac_item = raw_ac[criterion_index]
    if "S" in ac_item:
        description = ac_item["S"]
    elif "M" in ac_item:
        description = ac_item["M"].get("description", {}).get("S", "")
    else:
        description = str(ac_list[criterion_index])

    now = _now_z()
    note_suffix = _write_source_note_suffix(body)
    ac_updated = {"M": {
        "description": _ser_s(description),
        "evidence": _ser_s(evidence_text),
        "evidence_acceptance": {"BOOL": evidence_acceptance},
    }}
    status_word = "accepted" if evidence_acceptance else "updated"
    note_text = (
        f"Acceptance criterion [{criterion_index}] evidence {status_word}"
        f"{note_suffix}: {description[:80]}"
    )
    history_entry = {"M": {
        "timestamp": _ser_s(now), "status": _ser_s("worklog"),
        "description": _ser_s(note_text),
    }}

    # ENC-ISS-895: correlation_id must exist before the stamps below so record, audit item and the
    # [WRITE-AUDIT] line all carry the same value (server-generated when the caller sent none).
    _wa_ensure_correlation_id()

    # Build criteria summary
    criteria_summary = []
    for i, ac in enumerate(ac_list):
        if isinstance(ac, dict):
            desc = ac.get("description", str(ac))
            ev_acc = ac.get("evidence_acceptance", False)
        elif isinstance(ac, str):
            desc = ac
            ev_acc = False
        else:
            desc = str(ac)
            ev_acc = False
        if i == criterion_index:
            desc = description
            ev_acc = evidence_acceptance
        criteria_summary.append({"index": i, "description": desc[:100], "evidence_acceptance": ev_acc})

    all_accepted = all(c["evidence_acceptance"] for c in criteria_summary)

    update_expr = (
        f"SET acceptance_criteria[{criterion_index}] = :ac_item, "
        "updated_at = :now, last_update_note = :note, write_source = :wsrc, "
        "sync_version = if_not_exists(sync_version, :zero) + :one, "
        "history = list_append(if_not_exists(history, :empty), :hentry)"
    )
    # Same stamps as tracker.set: version_seq / feed_scope, correlation_id, write_tool, t_ack, projection_status.
    vseq_expr, vseq_vals = _version_seq_update_parts()
    update_expr += vseq_expr
    attr_values = {
        ":ac_item": ac_updated, ":now": _ser_s(now),
        ":note": _ser_s(note_text), ":wsrc": _build_write_source(body),
        ":zero": {"N": "0"}, ":one": {"N": "1"},
        ":hentry": {"L": [history_entry]}, ":empty": {"L": []},
    }
    attr_values.update(vseq_vals)

    # ENC-ISS-895 / ENC-TSK-S28-0D: the receipt is fixed BEFORE the write so the audit item and the
    # idempotency marker (same transaction) carry its hash / exact body.
    result: Dict[str, Any] = {
        "success": True, "record_id": record_id,
        "criterion_index": criterion_index,
        "evidence_acceptance": evidence_acceptance,
        "updated_at": now, "criteria_summary": criteria_summary,
        "all_criteria_accepted": all_accepted, "completion_eligible": all_accepted,
    }
    _s28_receipt = json.dumps(result, default=str)
    _s28_rhash = _s28_receipt_hash(_s28_receipt)
    _s28_ops: List[Dict] = [{"Update": {
        "TableName": DYNAMODB_TABLE, "Key": key,
        "UpdateExpression": update_expr,
        "ExpressionAttributeValues": attr_values,
    }}]
    _s28_ops.append(_s28_audit_put(
        DYNAMODB_TABLE, "update", project_id, record_id, 200, _s28_rhash,
        str(_normalize_write_source(body).get("provider") or ""),
    ))
    if _s28_key_val:
        _s28_ops.append(_s28_marker_put(
            DYNAMODB_TABLE, project_id, _s28_key_val, record_id, "update", 200, _s28_receipt, _s28_rhash))

    try:
        _wf_before_commit()
        _s28_commit(DYNAMODB_TABLE, _s28_ops)
    except ClientError as exc:
        _codes = _s28_txn_codes(exc)
        _failed = {i for i, c in enumerate(_codes or []) if c == "ConditionalCheckFailed"}
        if _s28_key_val and (len(_s28_ops) - 1) in _failed:  # marker lost a race: same key already committed
            _stored = _s28_idem_lookup(DYNAMODB_TABLE, project_id, _s28_key_val)
            if _stored is not None:
                return _s28_replay_response(_stored)
        logger.error("atomic update commit (evidence) failed: %s", exc)
        return _error(500, "Database write failed.")
    except Exception as exc:
        logger.error("atomic update commit (evidence) failed: %s", exc)
        return _error(500, "Database write failed.")

    return _response(200, result)


# ---------------------------------------------------------------------------
# Typed Relationship Edge Primitive (ENC-FTR-049)
# ---------------------------------------------------------------------------

_RELATIONSHIP_TYPES = frozenset({
    "blocks", "blocked-by",
    "duplicates", "duplicated-by",
    "relates-to",
    "parent-of", "child-of",
    "depends-on", "depended-on-by",
    "clones", "cloned-by",
    "affects", "affected-by",
    "tests", "tested-by",
    "consumes-from", "produces-for",
    # DVP-TSK-968 / DVP-FTR-106: Recipe + RecipeRun relationship types
    "recipe-uses-tool", "tool-used-by-recipe",
    "recipe-serves-project", "project-served-by-recipe",
    "recipe-implements-feature", "implemented-by-recipe",
    "run-instance-of-recipe", "recipe-has-run",
    "run-opened-escalation", "escalation-opened-by-run",
    # ENC-FTR-058: Plan primitive relationship types
    "plan-contains", "contained-by-plan",
    "plan-attached-doc", "doc-attached-to-plan",
    "plan-implements", "implemented-by-plan",
    # ENC-FTR-052 / ENC-TSK-C36: Lesson typed relationships
    "learned-from", "teaches",
    "supersedes", "superseded-by",
    # ENC-FTR-061 / ENC-TSK-C36: Handoff typed relationships
    "hands-off", "handed-off-by",
    # ENC-TSK-960 / ENC-TSK-C36: Coordination dispatch typed relationships
    "dispatches", "dispatched-by",
    # ENC-FTR-076 / ENC-TSK-E08: Component proposal provenance
    "component-proposed-by", "proposes-component",
    # ENC-FTR-077: Docstore subtype edges
    "investigates", "investigated-by",
    "tracks-wave-of", "has-wave-doc",
    # ENC-FTR-076 v2 / ENC-TSK-F45: Component-task lifecycle edges
    "designs", "designed-by",
    "implements", "implemented-by",
    "deploys", "deployed-by",
    # ENC-FTR-082 Phase A / AC-6: Pathway-telemetry traversal relationship.
    "pathway-traversed", "traversed-by",
    # ENC-TSK-C08 / ENC-FTR-064: Handoff Consolidation Engine provenance edges.
    "consolidated-from", "consolidates",
    "proposed-by", "proposes",
})

_INVERSE_PAIRS: Dict[str, str] = {
    "blocks": "blocked-by", "blocked-by": "blocks",
    "duplicates": "duplicated-by", "duplicated-by": "duplicates",
    "relates-to": "relates-to",
    "parent-of": "child-of", "child-of": "parent-of",
    "depends-on": "depended-on-by", "depended-on-by": "depends-on",
    "clones": "cloned-by", "cloned-by": "clones",
    "affects": "affected-by", "affected-by": "affects",
    "tests": "tested-by", "tested-by": "tests",
    "consumes-from": "produces-for", "produces-for": "consumes-from",
    # DVP-TSK-968 / DVP-FTR-106: Recipe + RecipeRun
    "recipe-uses-tool": "tool-used-by-recipe", "tool-used-by-recipe": "recipe-uses-tool",
    "recipe-serves-project": "project-served-by-recipe", "project-served-by-recipe": "recipe-serves-project",
    "recipe-implements-feature": "implemented-by-recipe", "implemented-by-recipe": "recipe-implements-feature",
    "run-instance-of-recipe": "recipe-has-run", "recipe-has-run": "run-instance-of-recipe",
    "run-opened-escalation": "escalation-opened-by-run", "escalation-opened-by-run": "run-opened-escalation",
    # ENC-FTR-058: Plan primitive
    "plan-contains": "contained-by-plan", "contained-by-plan": "plan-contains",
    "plan-attached-doc": "doc-attached-to-plan", "doc-attached-to-plan": "plan-attached-doc",
    "plan-implements": "implemented-by-plan", "implemented-by-plan": "plan-implements",
    # ENC-FTR-052 / ENC-TSK-C36: Lesson typed relationships
    "learned-from": "teaches", "teaches": "learned-from",
    "supersedes": "superseded-by", "superseded-by": "supersedes",
    # ENC-FTR-061 / ENC-TSK-C36: Handoff typed relationships
    "hands-off": "handed-off-by", "handed-off-by": "hands-off",
    # ENC-TSK-960 / ENC-TSK-C36: Coordination dispatch typed relationships
    "dispatches": "dispatched-by", "dispatched-by": "dispatches",
    # ENC-FTR-076 / ENC-TSK-E08: Component proposal provenance
    "component-proposed-by": "proposes-component",
    "proposes-component": "component-proposed-by",
    # ENC-FTR-077: Docstore subtype edges
    "investigates": "investigated-by", "investigated-by": "investigates",
    "tracks-wave-of": "has-wave-doc", "has-wave-doc": "tracks-wave-of",
    # ENC-FTR-076 v2 / ENC-TSK-F45: Component-task lifecycle edges
    "designs": "designed-by", "designed-by": "designs",
    "implements": "implemented-by", "implemented-by": "implements",
    "deploys": "deployed-by", "deployed-by": "deploys",
    # ENC-FTR-082 Phase A / AC-6: Pathway-telemetry traversal relationship.
    "pathway-traversed": "traversed-by", "traversed-by": "pathway-traversed",
    # ENC-TSK-C08 / ENC-FTR-064: Handoff Consolidation Engine provenance edges.
    "consolidated-from": "consolidates", "consolidates": "consolidated-from",
    "proposed-by": "proposes", "proposes": "proposed-by",
}

_OWL_CHARACTERISTICS: Dict[str, Dict[str, bool]] = {
    "blocks":        {"asymmetric": True, "irreflexive": True, "transitive": False},
    "blocked-by":    {"asymmetric": True, "irreflexive": True, "transitive": False},
    "duplicates":    {"asymmetric": True, "irreflexive": True, "transitive": False},
    "duplicated-by": {"asymmetric": True, "irreflexive": True, "transitive": False},
    "relates-to":    {"symmetric": True, "irreflexive": True, "transitive": False},
    "parent-of":     {"asymmetric": True, "irreflexive": True, "transitive": True},
    "child-of":      {"asymmetric": True, "irreflexive": True, "transitive": True},
    "depends-on":    {"asymmetric": True, "irreflexive": True, "transitive": True},
    "depended-on-by": {"asymmetric": True, "irreflexive": True, "transitive": True},
    "clones":        {"asymmetric": True, "irreflexive": True, "transitive": False},
    "cloned-by":     {"asymmetric": True, "irreflexive": True, "transitive": False},
    "affects":       {"asymmetric": True, "irreflexive": True, "transitive": False},
    "affected-by":   {"asymmetric": True, "irreflexive": True, "transitive": False},
    "tests":         {"asymmetric": True, "irreflexive": True, "transitive": False},
    "tested-by":     {"asymmetric": True, "irreflexive": True, "transitive": False},
    "consumes-from": {"asymmetric": True, "irreflexive": True, "transitive": False},
    "produces-for":  {"asymmetric": True, "irreflexive": True, "transitive": False},
    # DVP-TSK-968 / DVP-FTR-106: Recipe + RecipeRun
    "recipe-uses-tool": {"asymmetric": True, "irreflexive": True, "transitive": False},
    "tool-used-by-recipe": {"asymmetric": True, "irreflexive": True, "transitive": False},
    "recipe-serves-project": {"asymmetric": True, "irreflexive": True, "transitive": False},
    "project-served-by-recipe": {"asymmetric": True, "irreflexive": True, "transitive": False},
    "recipe-implements-feature": {"asymmetric": True, "irreflexive": True, "transitive": False},
    "implemented-by-recipe": {"asymmetric": True, "irreflexive": True, "transitive": False},
    "run-instance-of-recipe": {"asymmetric": True, "irreflexive": True, "transitive": False},
    "recipe-has-run": {"asymmetric": True, "irreflexive": True, "transitive": False},
    "run-opened-escalation": {"asymmetric": True, "irreflexive": True, "transitive": False},
    "escalation-opened-by-run": {"asymmetric": True, "irreflexive": True, "transitive": False},
    # ENC-FTR-058: Plan primitive
    "plan-contains":      {"asymmetric": True, "irreflexive": True, "transitive": False},
    "contained-by-plan":  {"asymmetric": True, "irreflexive": True, "transitive": False},
    "plan-attached-doc":  {"asymmetric": True, "irreflexive": True, "transitive": False},
    "doc-attached-to-plan": {"asymmetric": True, "irreflexive": True, "transitive": False},
    "plan-implements":    {"asymmetric": True, "irreflexive": True, "transitive": False},
    "implemented-by-plan": {"asymmetric": True, "irreflexive": True, "transitive": False},
    # ENC-FTR-052 / ENC-TSK-C36: Lesson typed relationships
    "learned-from":       {"asymmetric": True, "irreflexive": True, "transitive": False},
    "teaches":            {"asymmetric": True, "irreflexive": True, "transitive": False},
    "supersedes":         {"asymmetric": True, "irreflexive": True, "transitive": True},
    "superseded-by":      {"asymmetric": True, "irreflexive": True, "transitive": True},
    # ENC-FTR-061 / ENC-TSK-C36: Handoff typed relationships
    "hands-off":          {"asymmetric": True, "irreflexive": True, "transitive": False},
    "handed-off-by":      {"asymmetric": True, "irreflexive": True, "transitive": False},
    # ENC-TSK-960 / ENC-TSK-C36: Coordination dispatch typed relationships
    "dispatches":         {"asymmetric": True, "irreflexive": True, "transitive": False},
    "dispatched-by":      {"asymmetric": True, "irreflexive": True, "transitive": False},
    # ENC-FTR-082 Phase A / AC-6: Pathway-telemetry traversal relationship.
    "pathway-traversed":  {"asymmetric": True, "irreflexive": True, "transitive": False},
    "traversed-by":       {"asymmetric": True, "irreflexive": True, "transitive": False},
    # ENC-TSK-C08 / ENC-FTR-064: Handoff Consolidation Engine provenance edges.
    "consolidated-from":  {"asymmetric": True, "irreflexive": True, "transitive": False},
    "consolidates":       {"asymmetric": True, "irreflexive": True, "transitive": False},
    "proposed-by":        {"asymmetric": True, "irreflexive": True, "transitive": False},
    "proposes":           {"asymmetric": True, "irreflexive": True, "transitive": False},
}

# Domain/range constraints: {relationship_type: {source_types, target_types}}
# None means any record type is allowed.
_DOMAIN_RANGE_CONSTRAINTS: Dict[str, Dict[str, Optional[frozenset]]] = {
    "blocks":        {"source": frozenset({"task", "issue"}), "target": frozenset({"task", "issue"})},
    "blocked-by":    {"source": frozenset({"task", "issue"}), "target": frozenset({"task", "issue"})},
    "duplicates":    {"source": None, "target": None},
    "duplicated-by": {"source": None, "target": None},
    "relates-to":    {"source": None, "target": None},
    "parent-of":     {"source": None, "target": None},
    "child-of":      {"source": None, "target": None},
    "depends-on":    {"source": frozenset({"task", "issue"}), "target": frozenset({"task", "issue", "feature"})},
    "depended-on-by": {"source": frozenset({"task", "issue", "feature"}), "target": frozenset({"task", "issue"})},
    "clones":        {"source": None, "target": None},
    "cloned-by":     {"source": None, "target": None},
    "affects":       {"source": frozenset({"issue"}), "target": frozenset({"task", "feature"})},
    "affected-by":   {"source": frozenset({"task", "feature"}), "target": frozenset({"issue"})},
    "tests":         {"source": frozenset({"task"}), "target": frozenset({"feature", "issue"})},
    "tested-by":     {"source": frozenset({"feature", "issue"}), "target": frozenset({"task"})},
    "consumes-from": {"source": None, "target": None},
    "produces-for":  {"source": None, "target": None},
    # DVP-TSK-968 / DVP-FTR-106: Recipe + RecipeRun (endpoints are non-tracker ids; unconstrained)
    "recipe-uses-tool": {"source": None, "target": None},
    "tool-used-by-recipe": {"source": None, "target": None},
    "recipe-serves-project": {"source": None, "target": None},
    "project-served-by-recipe": {"source": None, "target": None},
    "recipe-implements-feature": {"source": None, "target": None},
    "implemented-by-recipe": {"source": None, "target": None},
    "run-instance-of-recipe": {"source": None, "target": None},
    "recipe-has-run": {"source": None, "target": None},
    "run-opened-escalation": {"source": None, "target": None},
    "escalation-opened-by-run": {"source": None, "target": None},
    # ENC-FTR-058: Plan primitive
    "plan-contains":      {"source": frozenset({"plan"}), "target": frozenset({"task", "issue", "feature"})},
    "contained-by-plan":  {"source": frozenset({"task", "issue", "feature"}), "target": frozenset({"plan"})},
    "plan-attached-doc":  {"source": frozenset({"plan"}), "target": None},  # target can be any (documents are not a record type)
    "doc-attached-to-plan": {"source": None, "target": frozenset({"plan"})},
    "plan-implements":    {"source": frozenset({"plan"}), "target": frozenset({"feature"})},
    "implemented-by-plan": {"source": frozenset({"feature"}), "target": frozenset({"plan"})},
    # ENC-FTR-052 / ENC-TSK-C36: Lesson typed relationships.
    # learned-from: lesson -> any record type (cross-project allowed; target unconstrained).
    # teaches: any record type -> lesson (inverse).
    "learned-from":       {"source": frozenset({"lesson"}), "target": None},
    "teaches":            {"source": None, "target": frozenset({"lesson"})},
    # ENC-TSK-I07 (Dedup P3): generalized from lesson-only to {lesson, issue, task}
    # so the supersession primitive (DOC-DF651F07D5C2 §7) covers duplicate
    # issue/issue and task/task collapse. Same-type + same-project is enforced by
    # the supersede operation guard (_supersede_precheck), not the domain/range
    # layer, because the OWL constraint only bounds endpoint record types.
    "supersedes":         {"source": frozenset({"lesson", "issue", "task"}), "target": frozenset({"lesson", "issue", "task"})},
    "superseded-by":      {"source": frozenset({"lesson", "issue", "task"}), "target": frozenset({"lesson", "issue", "task"})},
    # ENC-FTR-061 / ENC-TSK-C36: Handoff typed relationships. Targets are document IDs
    # in practice; documents are not a tracker record type so target is unconstrained.
    "hands-off":          {"source": None, "target": None},
    "handed-off-by":      {"source": None, "target": None},
    # ENC-TSK-960 / ENC-TSK-C36: Coordination dispatch typed relationships.
    "dispatches":         {"source": None, "target": frozenset({"task"})},
    "dispatched-by":      {"source": frozenset({"task"}), "target": None},
    # ENC-FTR-082 Phase A / AC-6: Pathway-telemetry traversal relationship. Endpoints
    # can be any governed record type (intent/anchor -> result node), so unconstrained.
    "pathway-traversed":  {"source": None, "target": None},
    "traversed-by":       {"source": None, "target": None},
    # ENC-TSK-C08 / ENC-FTR-064: HCE provenance edges. Endpoints are document IDs
    # (candidate / handoff) and the proposer record; documents are not a tracker
    # record type, so source/target are unconstrained (mirrors hands-off).
    "consolidated-from":  {"source": None, "target": None},
    "consolidates":       {"source": None, "target": None},
    "proposed-by":        {"source": None, "target": None},
    "proposes":           {"source": None, "target": None},
}

_TRANSITIVE_TYPES = frozenset(
    t for t, chars in _OWL_CHARACTERISTICS.items() if chars.get("transitive")
)


def _record_type_from_id(record_id: str) -> Optional[str]:
    """Extract record type from a human-readable ID like ENC-TSK-001."""
    parts = record_id.strip().upper().split("-")
    if len(parts) < 2:
        return None
    return _ID_SEGMENT_TO_TYPE.get(parts[1])


def _validate_rel_irreflexive(source_id: str, target_id: str) -> Optional[str]:
    if source_id.upper() == target_id.upper():
        return "Self-referencing relationships are not allowed (irreflexive constraint)."
    return None


def _validate_rel_domain_range(
    relationship_type: str, source_type: Optional[str], target_type: Optional[str]
) -> Optional[str]:
    constraints = _DOMAIN_RANGE_CONSTRAINTS.get(relationship_type)
    if not constraints:
        return f"Unknown relationship type: {relationship_type}"
    allowed_source = constraints["source"]
    allowed_target = constraints["target"]
    if allowed_source is not None and source_type not in allowed_source:
        return (
            f"Domain constraint violation: '{relationship_type}' requires source type "
            f"in {sorted(allowed_source)}, got '{source_type}'."
        )
    if allowed_target is not None and target_type not in allowed_target:
        return (
            f"Range constraint violation: '{relationship_type}' requires target type "
            f"in {sorted(allowed_target)}, got '{target_type}'."
        )
    return None


def _validate_rel_no_circular(
    project_id: str, source_id: str, target_id: str, relationship_type: str
) -> Optional[str]:
    """BFS from target following same-type edges to detect if source is reachable (cycle)."""
    if relationship_type not in _TRANSITIVE_TYPES:
        return None
    ddb = _get_ddb()
    visited: set = set()
    queue = [target_id.upper()]
    while queue and len(visited) < 100:
        current = queue.pop(0)
        if current in visited:
            continue
        visited.add(current)
        if current == source_id.upper():
            return (
                f"Circular reference detected: creating '{relationship_type}' from "
                f"{source_id} to {target_id} would create a cycle."
            )
        prefix = f"rel#{current}#{relationship_type}#"
        resp = ddb.query(
            TableName=DYNAMODB_TABLE,
            KeyConditionExpression="project_id = :pid AND begins_with(record_id, :prefix)",
            ExpressionAttributeValues={
                ":pid": _ser_s(project_id),
                ":prefix": _ser_s(prefix),
            },
            ProjectionExpression="record_id",
        )
        for item in resp.get("Items", []):
            sk = item.get("record_id", {}).get("S", "")
            parts = sk.split("#")
            if len(parts) >= 4:
                neighbor = parts[3]
                if neighbor not in visited:
                    queue.append(neighbor)
    return None


def _validate_rel_endpoints_exist(
    project_id: str, source_id: str, target_id: str
) -> Optional[str]:
    ddb = _get_ddb()
    for rid in (source_id, target_id):
        rtype = _record_type_from_id(rid)
        if not rtype:
            return f"Cannot determine record type from ID '{rid}'."
        key = _build_key(project_id, rtype, rid)
        resp = ddb.get_item(TableName=DYNAMODB_TABLE, Key=key, ProjectionExpression="project_id")
        if not resp.get("Item"):
            return f"Record '{rid}' does not exist in project '{project_id}'."
    return None


def _handle_create_relationship(project_id: str, body: Dict) -> Dict:
    """Create a typed relationship edge with auto-maintained inverse."""
    source_id = str(body.get("source_id", "")).strip().upper()
    target_id = str(body.get("target_id", "")).strip().upper()
    relationship_type = str(body.get("relationship_type", "")).strip().lower()
    reason = str(body.get("reason", "")).strip()
    weight = body.get("weight", 1.0)
    confidence = body.get("confidence", 1.0)
    provenance = str(body.get("provenance", "agent")).strip().lower()

    if not source_id or not target_id or not relationship_type:
        return _error(400, "source_id, target_id, and relationship_type are required.")
    if relationship_type not in _RELATIONSHIP_TYPES:
        return _error(400, f"Invalid relationship_type '{relationship_type}'. "
                      f"Valid types: {sorted(_RELATIONSHIP_TYPES)}")
    if not reason:
        return _error(400, "reason is required for relationship creation.")
    if provenance not in ("agent", "human", "system", "migration"):
        return _error(400, f"Invalid provenance '{provenance}'. "
                      "Valid: agent, human, system, migration.")
    try:
        weight = float(weight)
        confidence = float(confidence)
    except (ValueError, TypeError):
        return _error(400, "weight and confidence must be numeric.")
    if not (0.0 <= weight <= 1.0):
        return _error(400, "weight must be between 0.0 and 1.0.")
    if not (0.0 <= confidence <= 1.0):
        return _error(400, "confidence must be between 0.0 and 1.0.")

    source_type = _record_type_from_id(source_id)
    target_type = _record_type_from_id(target_id)

    err = _validate_rel_irreflexive(source_id, target_id)
    if err:
        return _error(400, err)
    err = _validate_rel_domain_range(relationship_type, source_type, target_type)
    if err:
        return _error(400, err)
    err = _validate_rel_endpoints_exist(project_id, source_id, target_id)
    if err:
        return _error(404, err)
    err = _validate_rel_no_circular(project_id, source_id, target_id, relationship_type)
    if err:
        return _error(409, err)

    # ENC-TSK-I07 (Dedup P3): supersession rides on the `superseded-by` edge.
    # Guard BEFORE creating the tombstone so we never leave a half-applied state
    # (idempotent re-supersede into the same canonical short-circuits to 200).
    _supersede_ctx = None
    if (relationship_type == "superseded-by"
            and source_type in _SUPERSEDABLE_TYPES
            and target_type in _SUPERSEDABLE_TYPES):
        _pre = _supersede_precheck(project_id, source_id, target_id)
        if "error" in _pre:
            return _error(_pre["status"], _pre["error"])
        if _pre.get("idempotent"):
            return _response(200, _pre["result"])
        _supersede_ctx = _pre

    inverse_type = _INVERSE_PAIRS[relationship_type]
    now = dt.datetime.now(dt.timezone.utc).isoformat()

    forward_sk = f"rel#{source_id}#{relationship_type}#{target_id}"
    inverse_sk = f"rel#{target_id}#{inverse_type}#{source_id}"

    ws = body.get("write_source", {})

    def _rel_item(sk: str, rel_type: str, src: str, tgt: str, is_inv: bool, canon_sk: str) -> Dict:
        return {
            "project_id": _ser_s(project_id),
            "record_id": _ser_s(sk),
            "record_type": _ser_s("relationship"),
            "relationship_type": _ser_s(rel_type),
            "source_id": _ser_s(src),
            "target_id": _ser_s(tgt),
            "weight": {"N": str(weight)},
            "confidence": {"N": str(confidence)},
            "reason": _ser_s(reason),
            "provenance": _ser_s(provenance),
            "is_inverse": {"BOOL": is_inv},
            "canonical_edge_id": _ser_s(canon_sk),
            "created_at": _ser_s(now),
            "updated_at": _ser_s(now),
            "write_source": _ser_value(ws) if ws else _ser_value({}),
            "write_kind": _ser_s("governed"),  # ENC-TSK-S47-0B
        }

    forward_item = _rel_item(forward_sk, relationship_type, source_id, target_id, False, forward_sk)
    inverse_item = _rel_item(inverse_sk, inverse_type, target_id, source_id, True, forward_sk)

    ddb = _get_ddb()
    try:
        from enceladus_shared.relationship_store import build_create_transact_puts

        ddb.transact_write_items(
            TransactItems=build_create_transact_puts(
                DYNAMODB_TABLE, forward_item, inverse_item
            )
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "TransactionCanceledException":
            reasons = exc.response.get("CancellationReasons", [])
            for r in reasons:
                if r.get("Code") == "ConditionalCheckFailed":
                    return _error(409, f"Relationship already exists: {relationship_type} "
                                  f"from {source_id} to {target_id}.")
            return _error(500, f"Transaction failed: {exc}")
        raise

    _resp_body = {
        "success": True,
        "forward_edge": forward_sk,
        "inverse_edge": inverse_sk,
        "relationship_type": relationship_type,
        "source_id": source_id,
        "target_id": target_id,
        "weight": weight,
        "confidence": confidence,
        "reason": reason,
        "provenance": provenance,
        "created_at": now,
    }
    # ENC-TSK-I07: the `superseded-by` tombstone now exists — apply side-effects
    # (idempotent edge migration onto the canonical + transition B to `superseded`).
    if _supersede_ctx is not None:
        _resp_body["supersession"] = _apply_supersession(
            project_id, source_id, target_id, _supersede_ctx, body)
    return _response(201, _resp_body)


def _handle_archive_relationship(project_id: str, params: Dict) -> Dict:
    """Soft-delete a typed relationship edge by setting status=archived.

    No DynamoDB DeleteItem — data is preserved for audit. Graph sync
    removes the Neo4j edge when it sees status=archived.

    Reads source_id, target_id, relationship_type from query params (not body)
    because APIGW HTTP API does not reliably forward request body for DELETE.
    """
    source_id = str(params.get("source_id", "")).strip().upper()
    target_id = str(params.get("target_id", "")).strip().upper()
    relationship_type = str(params.get("relationship_type", "")).strip().lower()

    if not source_id or not target_id or not relationship_type:
        return _error(400, "source_id, target_id, and relationship_type are required.")
    if relationship_type not in _RELATIONSHIP_TYPES:
        return _error(400, f"Invalid relationship_type '{relationship_type}'.")

    inverse_type = _INVERSE_PAIRS[relationship_type]
    forward_sk = f"rel#{source_id}#{relationship_type}#{target_id}"
    inverse_sk = f"rel#{target_id}#{inverse_type}#{source_id}"
    now = dt.datetime.now(dt.timezone.utc).isoformat()

    ddb = _get_ddb()
    try:
        from enceladus_shared.relationship_store import build_archive_transact_updates

        ddb.transact_write_items(
            TransactItems=_stamp_governed_transact_updates(build_archive_transact_updates(
                DYNAMODB_TABLE,
                project_id_attr=_ser_s(project_id),
                forward_sk=forward_sk,
                inverse_sk=inverse_sk,
                archived_at_attr=_ser_s(now),
            ))
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "TransactionCanceledException":
            return _error(404, f"Relationship not found: {relationship_type} "
                          f"from {source_id} to {target_id}.")
        raise

    _arch_body = {
        "success": True,
        "archived_forward": forward_sk,
        "archived_inverse": inverse_sk,
        "archived_at": now,
    }
    # ENC-TSK-I07: archiving a `superseded-by` edge un-supersedes the source —
    # restores its pre-supersession status, retrieval/triage eligibility, and
    # migrated edges (§7 reversibility).
    if (relationship_type == "superseded-by"
            and _record_type_from_id(source_id) in _SUPERSEDABLE_TYPES):
        _rev = _revert_supersession(project_id, source_id, {})
        if _rev:
            _arch_body["unsupersession"] = _rev
    return _response(200, _arch_body)


def _handle_list_relationships(project_id: str, query_params: Dict) -> Dict:
    """List relationship edges with optional filters."""
    source_id = str(query_params.get("source_id", "")).strip().upper()
    target_id = str(query_params.get("target_id", "")).strip().upper()
    relationship_type = str(query_params.get("relationship_type", "")).strip().lower()
    min_weight = query_params.get("min_weight", "")
    provenance_filter = str(query_params.get("provenance", "")).strip().lower()
    page_size = min(int(query_params.get("page_size", "50")), 200)

    ddb = _get_ddb()

    if source_id and relationship_type:
        sk_prefix = f"rel#{source_id}#{relationship_type}#"
    elif source_id:
        sk_prefix = f"rel#{source_id}#"
    elif target_id and relationship_type:
        inverse_type = _INVERSE_PAIRS.get(relationship_type, "")
        if not inverse_type:
            return _error(400, f"Invalid relationship_type '{relationship_type}'.")
        sk_prefix = f"rel#{target_id}#{inverse_type}#"
    elif target_id:
        sk_prefix = f"rel#{target_id}#"
    else:
        sk_prefix = "rel#"

    kwargs: Dict[str, Any] = {
        "Limit": page_size,
    }

    cursor = query_params.get("cursor", "")
    exclusive_start_key = None
    if cursor:
        try:
            import base64
            exclusive_start_key = json.loads(base64.b64decode(cursor))
        except Exception:
            pass

    from enceladus_shared.relationship_store import query_relationship_raw_items

    items, last_key = query_relationship_raw_items(
        ddb,
        DYNAMODB_TABLE,
        project_id,
        sk_prefix,
        ser_s=_ser_s,
        limit=page_size,
        exclusive_start_key=exclusive_start_key,
    )

    results = []
    for item in items:
        rec = _deser_item(item)
        if rec.get("record_type") != "relationship":
            continue
        if rec.get("is_inverse", False):
            continue
        if rec.get("status") == "archived":
            continue
        if min_weight:
            try:
                if float(rec.get("weight", 1.0)) < float(min_weight):
                    continue
            except (ValueError, TypeError):
                pass
        if provenance_filter and rec.get("provenance", "") != provenance_filter:
            continue
        if target_id and not source_id:
            pass
        results.append({
            "source_id": rec.get("source_id", ""),
            "target_id": rec.get("target_id", ""),
            "relationship_type": rec.get("relationship_type", ""),
            "weight": rec.get("weight", 1.0),
            "confidence": rec.get("confidence", 1.0),
            "reason": rec.get("reason", ""),
            "provenance": rec.get("provenance", ""),
            "created_at": rec.get("created_at", ""),
            "canonical_edge_id": rec.get("canonical_edge_id", ""),
        })

    response_body: Dict[str, Any] = {
        "success": True,
        "relationships": results,
        "count": len(results),
    }

    if last_key:
        import base64
        response_body["next_cursor"] = base64.b64encode(
            json.dumps(last_key, default=str).encode()
        ).decode()

    return _response(200, response_body)


# ---------------------------------------------------------------------------
# ENC-TSK-I07 (Dedup P3): Supersession primitive — DOC-DF651F07D5C2 §7
# ---------------------------------------------------------------------------
# Soft, reversible, non-destructive collapse of a duplicate record B into a
# canonical A. The operation rides on the typed `superseded-by` edge: creating
# B-[superseded-by]->A between two same-type, same-project issue/task records
# triggers supersession; archiving that edge reverts it. `superseded` is reached
# ONLY through this operation (never the generic status-PATCH path), which
# guarantees the tombstone edge + idempotent edge migration + evidence freeze
# happen atomically with the status transition. Records are preserved for audit
# (closed-not-deleted semantics); only B's active participation is retired.

_SUPERSEDABLE_TYPES = frozenset({"issue", "task"})


def _accepted_evidence_count(item_data: Dict) -> int:
    """Number of acceptance_criteria entries with evidence_acceptance=true."""
    n = 0
    for ac in item_data.get("acceptance_criteria", []) or []:
        if isinstance(ac, dict) and ac.get("evidence_acceptance"):
            n += 1
    return n


def _supersede_precheck(project_id: str, b_id: str, a_id: str) -> Dict:
    """Guard supersession before any write (DOC-DF651F07D5C2 §4.0/§4.3/§7).

    Returns a context dict on success ({_b_data,_a_data,_type,_prev_status}),
    {"error": msg, "status": code} to reject, or {"idempotent": True, "result": ...}
    when B is already superseded into the same canonical (no-op success).
    """
    b_type = _record_type_from_id(b_id)
    a_type = _record_type_from_id(a_id)
    if b_type not in _SUPERSEDABLE_TYPES or a_type not in _SUPERSEDABLE_TYPES:
        return {"error": f"Supersession applies to issue/task records only (got {b_type} -> {a_type}).", "status": 400}
    if b_type != a_type:
        return {"error": f"Supersession requires same record_type (got {b_type} superseded-by {a_type}); cross-type is a category error (§4.0).", "status": 400}
    b_raw = _get_record_raw(project_id, b_type, b_id)
    if b_raw is None:
        return {"error": f"Superseded record not found: {b_id}", "status": 404}
    a_raw = _get_record_raw(project_id, a_type, a_id)
    if a_raw is None:
        return {"error": f"Canonical record not found: {a_id}", "status": 404}
    b_data = _deser_item(b_raw)
    a_data = _deser_item(a_raw)
    if (a_data.get("project_id") or project_id) != (b_data.get("project_id") or project_id):
        return {"error": "Supersession requires same project (cross-project is a category error, §4.0).", "status": 400}
    if a_data.get("status") == "superseded":
        return {"error": f"Canonical {a_id} is itself superseded (into {a_data.get('superseded_by')}); choose the surviving canonical.", "status": 409}
    cur = b_data.get("status")
    if cur == "superseded":
        existing = str(b_data.get("superseded_by") or "").upper()
        if existing == a_id:
            return {"idempotent": True, "result": {
                "success": True, "idempotent": True,
                "superseded_id": b_id, "canonical_id": a_id,
                "note": "already superseded into canonical",
            }}
        return {"error": f"{b_id} is already superseded into {existing}; un-supersede before re-targeting.", "status": 409}
    # Evidence-orphan guard (§4.3/§7): B must hold no accepted acceptance-evidence
    # the canonical lacks. Conservative count proxy; issues carry no
    # acceptance_criteria so this is a no-op for issue/issue collapse.
    if _accepted_evidence_count(b_data) > _accepted_evidence_count(a_data):
        return {"error": (f"Evidence-orphan conflict: {b_id} holds more accepted acceptance-evidence than "
                          f"canonical {a_id}. Route to human adjudication (T-MID) rather than mechanical "
                          f"supersession (§4.3)."), "status": 409}
    return {"_b_data": b_data, "_a_data": a_data, "_type": b_type, "_prev_status": cur or "open"}


def _put_relationship_pair_idempotent(project_id: str, source_id: str, target_id: str,
                                      rel_type: str, reason: str, body: Dict) -> bool:
    """MERGE-create a forward+inverse typed edge. Returns True if newly created,
    False if it already existed (idempotent). Skips re-validation: callers pass
    endpoints already proven valid (same record_type as the migrated-from node)."""
    inverse_type = _INVERSE_PAIRS.get(rel_type)
    if not inverse_type:
        return False
    now = dt.datetime.now(dt.timezone.utc).isoformat()
    forward_sk = f"rel#{source_id}#{rel_type}#{target_id}"
    inverse_sk = f"rel#{target_id}#{inverse_type}#{source_id}"
    ws = body.get("write_source", {}) if body else {}

    def _item(sk: str, rtype: str, src: str, tgt: str, is_inv: bool) -> Dict:
        return {
            "project_id": _ser_s(project_id), "record_id": _ser_s(sk),
            "record_type": _ser_s("relationship"), "relationship_type": _ser_s(rtype),
            "source_id": _ser_s(src), "target_id": _ser_s(tgt),
            "weight": {"N": "1.0"}, "confidence": {"N": "1.0"},
            "reason": _ser_s(reason), "provenance": _ser_s("migration"),
            "is_inverse": {"BOOL": is_inv}, "canonical_edge_id": _ser_s(forward_sk),
            "created_at": _ser_s(now), "updated_at": _ser_s(now),
            "write_source": _ser_value(ws) if ws else _ser_value({}),
            "write_kind": _ser_s("governed"),  # ENC-TSK-S47-0B
        }

    try:
        _get_ddb().transact_write_items(TransactItems=[
            {"Put": {"TableName": DYNAMODB_TABLE, "Item": _item(forward_sk, rel_type, source_id, target_id, False),
                     "ConditionExpression": "attribute_not_exists(record_id)"}},
            {"Put": {"TableName": DYNAMODB_TABLE, "Item": _item(inverse_sk, inverse_type, target_id, source_id, True),
                     "ConditionExpression": "attribute_not_exists(record_id)"}},
        ])
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "TransactionCanceledException":
            return False  # already exists -> idempotent no-op
        raise


def _unarchive_relationship_edge(project_id: str, source_id: str, target_id: str, rel_type: str) -> bool:
    """Reverse _handle_archive_relationship: clear status=archived on forward+inverse
    so graph_sync re-projects the edge (rel_status != 'archived' -> upsert)."""
    inverse_type = _INVERSE_PAIRS.get(rel_type)
    if not inverse_type:
        return False
    forward_sk = f"rel#{source_id}#{rel_type}#{target_id}"
    inverse_sk = f"rel#{target_id}#{inverse_type}#{source_id}"
    now = dt.datetime.now(dt.timezone.utc).isoformat()
    try:
        _get_ddb().transact_write_items(TransactItems=[
            {"Update": {"TableName": DYNAMODB_TABLE,
                        "Key": {"project_id": _ser_s(project_id), "record_id": _ser_s(forward_sk)},
                        "UpdateExpression": "REMOVE #st SET unarchived_at = :now, write_kind = :wk",
                        "ExpressionAttributeNames": {"#st": "status"},
                        "ExpressionAttributeValues": {":now": _ser_s(now), ":wk": _ser_s("governed")},
                        "ConditionExpression": "attribute_exists(record_id)"}},
            {"Update": {"TableName": DYNAMODB_TABLE,
                        "Key": {"project_id": _ser_s(project_id), "record_id": _ser_s(inverse_sk)},
                        "UpdateExpression": "REMOVE #st SET unarchived_at = :now, write_kind = :wk",
                        "ExpressionAttributeNames": {"#st": "status"},
                        "ExpressionAttributeValues": {":now": _ser_s(now), ":wk": _ser_s("governed")},
                        "ConditionExpression": "attribute_exists(record_id)"}},
        ])
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "TransactionCanceledException":
            return False
        raise


def _migrate_typed_edges(project_id: str, b_id: str, a_id: str, body: Dict) -> List[Dict]:
    """Re-point B's typed relationship edges onto canonical A, idempotently (§7).

    Every active typed edge incident to B is stored as an item with SK prefix
    `rel#{B}#` (B is the source endpoint of that stored item — both the forward
    edges B originates and the inverse legs of edges that target B). For each,
    create the A-equivalent (A as source, same rel_type, same other endpoint) if
    absent, then soft-archive the B edge. Idempotent and order-free. The
    superseded-by/supersedes tombstone is never migrated; edges whose other
    endpoint is the canonical are skipped (no self-loop). Returns descriptors for
    reversibility bookkeeping (stored on B.superseded_migrated_edges)."""
    ddb = _get_ddb()
    migrated: List[Dict] = []
    resp = ddb.query(
        TableName=DYNAMODB_TABLE,
        KeyConditionExpression="project_id = :pid AND begins_with(record_id, :pfx)",
        ExpressionAttributeValues={":pid": _ser_s(project_id), ":pfx": _ser_s(f"rel#{b_id}#")},
    )
    for raw in resp.get("Items", []):
        rec = _deser_item(raw)
        if rec.get("record_type") != "relationship":
            continue
        if rec.get("status") == "archived":
            continue
        rtype = rec.get("relationship_type", "")
        if rtype in ("superseded-by", "supersedes"):
            continue  # never migrate the tombstone itself
        other = str(rec.get("target_id", "")).upper()
        if not other or other == a_id or other == b_id:
            continue
        created = _put_relationship_pair_idempotent(
            project_id, a_id, other, rtype, f"edge migrated from superseded {b_id} (ENC-TSK-I07)", body)
        _handle_archive_relationship(project_id, {
            "source_id": b_id, "target_id": other, "relationship_type": rtype})
        migrated.append({"rel_type": rtype, "other_id": other, "created_on_canonical": created})
    return migrated


def _apply_supersession(project_id: str, b_id: str, a_id: str, ctx: Dict, body: Dict) -> Dict:
    """Execute supersession side-effects after the `superseded-by` tombstone exists.
    Migrates B's other typed edges onto A, then transitions B to the terminal
    `superseded` state with provenance fields for reversibility. Evidence freeze is
    implicit: _handle_acceptance_evidence rejects writes while status==superseded."""
    b_type = ctx["_type"]
    prev_status = ctx["_prev_status"]
    now = _now_z()
    migrated = _migrate_typed_edges(project_id, b_id, a_id, body)
    note = f"Superseded into {a_id}{_write_source_note_suffix(body)}"
    hist = {"M": {"timestamp": _ser_s(now), "status": _ser_s("superseded"), "description": _ser_s(note)}}
    _update_sequenced(_get_ddb(),
        TableName=DYNAMODB_TABLE, Key=_build_key(project_id, b_type, b_id),
        UpdateExpression=(
            "SET write_kind = :wk, #st = :superseded, superseded_by = :canon, superseded_at = :now, "
            "pre_supersession_status = if_not_exists(pre_supersession_status, :prev), "
            "superseded_migrated_edges = :migrated, "
            "updated_at = :now, last_update_note = :note, write_source = :wsrc, "
            "sync_version = if_not_exists(sync_version, :zero) + :one, "
            "history = list_append(if_not_exists(history, :empty), :h)"
        ),
        ExpressionAttributeNames={"#st": "status"},
        ExpressionAttributeValues={
            ":wk": {"S": "governed"},
            ":superseded": _ser_s("superseded"), ":canon": _ser_s(a_id), ":now": _ser_s(now),
            ":prev": _ser_s(prev_status), ":migrated": _ser_value(migrated),
            ":note": _ser_s(note), ":wsrc": _build_write_source(body),
            ":zero": {"N": "0"}, ":one": {"N": "1"}, ":empty": {"L": []}, ":h": {"L": [hist]},
        },
    )
    return {
        "superseded_id": b_id, "canonical_id": a_id, "record_type": b_type,
        "migrated_edges": migrated, "migrated_edge_count": len(migrated),
        "superseded_at": now, "pre_supersession_status": prev_status, "reversible": True,
    }


def _revert_supersession(project_id: str, b_id: str, body: Dict) -> Optional[Dict]:
    """Reverse supersession: restore B's eligibility/status (§7 reversibility).
    Un-archives B's migrated edges (restoring B's neighborhood) and restores B's
    pre-supersession status. The canonical's gained edges are intentionally left
    in place (a coherence gain costly to safely un-merge — documented asymmetry,
    tracked as an I07 follow-on). Returns a summary, or None if B is not superseded."""
    b_type = _record_type_from_id(b_id)
    if b_type not in _SUPERSEDABLE_TYPES:
        return None
    b_raw = _get_record_raw(project_id, b_type, b_id)
    if b_raw is None:
        return None
    b_data = _deser_item(b_raw)
    if b_data.get("status") != "superseded":
        return None
    prev = b_data.get("pre_supersession_status") or "open"
    now = _now_z()
    restored: List[Dict] = []
    for m in b_data.get("superseded_migrated_edges", []) or []:
        rtype = m.get("rel_type") if isinstance(m, dict) else None
        other = m.get("other_id") if isinstance(m, dict) else None
        if rtype and other and _unarchive_relationship_edge(project_id, b_id, str(other), str(rtype)):
            restored.append({"rel_type": rtype, "other_id": other})

    # ENC-TSK-I09 (Dedup P5): if THIS supersession was performed by the MECHANICAL
    # arc-walker (write_source actor == system:arc-walker), an io walk-back of it
    # is corrective will exercised against an auto-merge. Per DOC-DF651F07D5C2 §6/§8
    # that PERMANENTLY demotes the record to ATTESTATION: latch auto_walk_opt_out=true
    # on the restored record (rides the same atomic write) and emit the Artifact-Genesis
    # latch telemetry. The arc-walker can never clear the latch (ENC-FTR-111 AC-2), so
    # the record is never auto-merged again. Human-approved (ENC-TSK-I08) supersessions
    # carry provenance=human / a non-walker provider and are intentionally NOT latched.
    prior_ws = b_data.get("write_source") or {}
    auto_merged = ARC_WALKER_ACTOR in (
        str(prior_ws.get("provider", "")).strip().lower(),
        str(prior_ws.get("channel", "")).strip().lower(),
    )

    note = f"Un-superseded (restored to {prev}){_write_source_note_suffix(body)}"
    hist_entries = [{"M": {"timestamp": _ser_s(now), "status": _ser_s(prev), "description": _ser_s(note)}}]
    set_clause = (
        "SET write_kind = :wk, #st = :prev, updated_at = :now, last_update_note = :note, write_source = :wsrc, "
        "sync_version = if_not_exists(sync_version, :zero) + :one, "
    )
    eav: Dict[str, Any] = {
        ":prev": _ser_s(prev), ":now": _ser_s(now), ":note": _ser_s(note),
        ":wsrc": _build_write_source(body),
        ":zero": {"N": "0"}, ":one": {"N": "1"}, ":empty": {"L": []},
        ":wk": {"S": "governed"},  # ENC-TSK-S47-0B
    }
    latched_by = ""
    if auto_merged:
        latched_by = str(_normalize_write_source(body).get("provider", "")).strip() or "io"
        set_clause += "auto_walk_opt_out = :optout, "
        eav[":optout"] = {"BOOL": True}
        hist_entries.append(_opt_out_latch_history_entry(now, latched_by, "superseded", prev, "auto-merge walk-back"))
    set_clause += "history = list_append(if_not_exists(history, :empty), :h) "
    set_clause += "REMOVE superseded_by, superseded_at, pre_supersession_status, superseded_migrated_edges"
    eav[":h"] = {"L": hist_entries}

    _update_sequenced(_get_ddb(),
        TableName=DYNAMODB_TABLE, Key=_build_key(project_id, b_type, b_id),
        UpdateExpression=set_clause,
        ExpressionAttributeNames={"#st": "status"},
        ExpressionAttributeValues=eav,
    )
    if auto_merged:
        _emit_opt_out_latch_event(project_id, b_type, b_id, "superseded", prev,
                                  "auto-merge walk-back", latched_by)
    return {"unsuperseded_id": b_id, "restored_status": prev, "restored_edges": restored,
            "unsuperseded_at": now, "auto_walk_opt_out_latched": auto_merged}


# ---------------------------------------------------------------------------
# ENC-TSK-I08 (Dedup P4): io-approval-gated tier-review surface.
#
# Promotes the offline I05 detector (clusters) + I06 certainty model (per-pair
# verdicts) into a LIVE governed approval surface. It PROPOSES; io APPROVES.
# Two ops on POST /{project}/dedup-review:
#   op=propose  — pure, mutation-free tier derivation (any authenticated caller).
#   op=approve  — io-Cognito-only; executes soft supersession by reusing the I07
#                 `superseded-by` primitive. The agent/internal-key path is
#                 rejected (never self-authorizes). See DOC-DF651F07D5C2 §5/§7/§8.
#
# NO auto-merge here: T-HIGH (certificate-certified) is deferred to ENC-TSK-I09's
# flag-gated arc-walker and is never actioned by this surface.
# ---------------------------------------------------------------------------

# Tier ladder boundaries (DOC-DF651F07D5C2 §5). T-MID floor and the review/distinct
# boundary are parameters; defaults match the design doc and I06's review_prob.
_DEDUP_TAU_MID = 0.95          # calibrated_prob >= tau_mid (cert not passed) -> T-MID
_DEDUP_REVIEW_FLOOR = 0.50     # calibrated_prob >= review_floor -> at least T-LOW; below -> distinct
_DEDUP_TIER_RANK = {"T-LOW": 1, "T-MID": 2, "T-HIGH": 3}
_DEDUP_ACTIONABLE_TIERS = ("T-HIGH", "T-MID", "T-LOW")

# ENC-TSK-I09 (Dedup P5): the earned-precision floor that licenses MECHANICAL
# auto-merge (DOC-DF651F07D5C2 §4.3). A T-HIGH pair's certificate is honored by
# the arc-walker ONLY when its 95% lower confidence bound on precision clears this
# value. Structural guarantee (per-pair), independent of the operational flag.
# Callers may RAISE the floor but never lower it below this constant.
_DEDUP_CERT_PRECISION_LCB_FLOOR = 0.999


def _dedup_auto_merge_enabled() -> bool:
    """ENC-TSK-I09: the operational gate. Auto-merge stays DARK (shadow / propose-only)
    until io enables this flag — which the design says is turned on ONLY after the
    certificate precision floor has been empirically certified (DOC-DF651F07D5C2 §4.3/§13)."""
    return _appconfig_flag("enable_dedup_auto_merge", env_fallback="ENABLE_DEDUP_AUTO_MERGE")


def _dedup_auto_merge_kill_switch() -> bool:
    """ENC-TSK-I09: the global kill switch (DOC-DF651F07D5C2 §8). When truthy the
    arc-walker auto-merge halts instantly regardless of the enable flag — checked
    FIRST, before any eligibility evaluation or write."""
    return _appconfig_flag("dedup_auto_merge_kill_switch", env_fallback="DEDUP_AUTO_MERGE_KILL_SWITCH")


def _dedup_auto_merge_cert_holds(verdict: Optional[Dict], lcb_floor: float) -> Tuple[bool, str]:
    """ENC-TSK-I09: does this verdict carry a passing P2 certificate that licenses a
    MECHANICAL merge (DOC-DF651F07D5C2 §4.3)? Requires the conjunctive certificate to
    have PASSED and its 95% precision lower confidence bound to clear the floor. The
    verdict must be the DIRECT (canonical, member) pair — the caller looks it up by the
    canonical-anchored pair key, so a (member, neighbor) verdict can never satisfy this
    (no transitive chain-drag, §4.4). Returns (holds, reason_when_not)."""
    if not verdict:
        return False, "no direct certificate against the chosen canonical (no chain-drag, §4.4)"
    cert = verdict.get("certificate") or {}
    if cert.get("passed") is not True:
        return False, "certificate not passed (P2 CERT does not hold)"
    lcb = cert.get("precision_lcb")
    try:
        lcb = float(lcb)
    except (TypeError, ValueError):
        return False, "certificate precision_lcb missing or non-numeric"
    if lcb < lcb_floor:
        return False, f"certificate precision LCB {lcb} < required floor {lcb_floor}"
    return True, ""


def _dedup_member_opt_out_latched(project_id: str, member_id: str) -> Tuple[bool, Optional[str]]:
    """ENC-TSK-I09: is the auto_walk_opt_out circuit breaker latched on this member?
    A latched record is demoted to ATTESTATION and the arc-walker MUST NOT auto-merge
    it (DOC-DF651F07D5C2 §6; ENC-FTR-111 AC-2). Note: the latch blocks ONLY the
    mechanical walker — the io-Cognito approval path (ENC-TSK-I08) is unaffected.
    Returns (latched, error_when_not_readable)."""
    mtype = _record_type_from_id(member_id)
    raw = _get_record_raw(project_id, mtype, member_id)
    if raw is None:
        return False, f"member record not found: {member_id}"
    data = _deser_item(raw)
    return bool(data.get("auto_walk_opt_out")), None


def _dedup_pair_key(a: str, b: str) -> Tuple[str, str]:
    """Orientation-stable pair key (uppercased, a <= b) — matches I05 edges and
    I06 verdict pair keys so a verdict joins to a cluster's (canonical, member) pair."""
    a2, b2 = str(a).strip().upper(), str(b).strip().upper()
    return (a2, b2) if a2 <= b2 else (b2, a2)


def _dedup_pair_tier(verdict: Optional[Dict], tau_mid: float, review_floor: float) -> str:
    """Map one I06 verdict to the design-doc tier ladder (DOC-DF651F07D5C2 §5).

    certificate passed (or I06 tier 'auto-merge')      -> T-HIGH  (I09's domain)
    calibrated_prob >= tau_mid                          -> T-MID
    calibrated_prob >= review_floor                     -> T-LOW
    else / no verdict (I06 is the tiering authority)    -> distinct  (not surfaced)
    """
    if not verdict:
        return "distinct"
    cert = verdict.get("certificate") or {}
    if cert.get("passed") is True or verdict.get("tier") == "auto-merge":
        return "T-HIGH"
    prob = verdict.get("calibrated_prob")
    if prob is None:
        return "distinct"
    try:
        prob = float(prob)
    except (TypeError, ValueError):
        return "distinct"
    if prob >= tau_mid:
        return "T-MID"
    if prob >= review_floor:
        return "T-LOW"
    return "distinct"


def _dedup_cluster_tier(duplicate_tiers: Sequence[str]) -> Optional[str]:
    """Conservative (least-confident) tier across a cluster's surfaced duplicates.
    Any T-LOW member pulls the whole cluster to T-LOW; all-T-MID-or-better with at
    least one T-MID -> T-MID; all T-HIGH -> T-HIGH. Returns None if none surfaced."""
    ranks = [_DEDUP_TIER_RANK[t] for t in duplicate_tiers if t in _DEDUP_TIER_RANK]
    if not ranks:
        return None
    return {1: "T-LOW", 2: "T-MID", 3: "T-HIGH"}[min(ranks)]


def _dedup_homogeneous(record_ids: Sequence[str]) -> Tuple[bool, Optional[str]]:
    """Hard-floor type check (§4.0): all ids must resolve to a single record_type
    from their ENC-<TYPE>- prefix. Returns (is_homogeneous, the_type_or_None).
    Same-project is enforced per-pair downstream by _supersede_precheck (needs DDB)."""
    types = {_record_type_from_id(str(r)) for r in record_ids if str(r).strip()}
    if len(types) == 1:
        return True, next(iter(types))
    return False, None


def _dedup_build_proposal(cluster: Dict, verdict_index: Dict[Tuple[str, str], Dict],
                          tau_mid: float, review_floor: float) -> Dict:
    """Build one tiered proposal from an I05 cluster + the I06 verdict index.

    Cross-type clusters are never surfaced (hard floor). Per-duplicate tiers are
    derived from each (canonical, duplicate) verdict; 'distinct' duplicates are
    dropped. The cluster tier determines the approval granularity offered to io:
      T-MID  -> 'plan'       (io approves the whole-cluster plan)
      T-LOW  -> 'per-record' (io approves the whole cluster OR a selected subset)
      T-HIGH -> 'deferred'   (ENC-TSK-I09 auto-merge; NOT actionable here)
    """
    cluster_id = cluster.get("cluster_id")
    rtype = cluster.get("record_type")
    project_id = cluster.get("project_id")
    canonical = str(cluster.get("canonical", "")).strip().upper()
    members = [str(m).strip().upper() for m in (cluster.get("members") or []) if str(m).strip()]

    if not canonical or canonical not in members:
        return {"cluster_id": cluster_id, "record_type": rtype, "project_id": project_id,
                "excluded": True, "reason": "cluster missing a canonical member"}

    homo, htype = _dedup_homogeneous(members)
    if not homo or htype not in _SUPERSEDABLE_TYPES:
        # Cross-type, or a type supersession does not apply to: never surfaced (§4.0).
        return {"cluster_id": cluster_id, "record_type": rtype, "project_id": project_id,
                "excluded": True,
                "reason": f"hard-floor excluded (record_type={htype or 'mixed'} not a same-type "
                          f"supersedable cluster; §4.0)"}

    dup_entries: List[Dict] = []
    for d in members:
        if d == canonical:
            continue
        v = verdict_index.get(_dedup_pair_key(canonical, d))
        tier = _dedup_pair_tier(v, tau_mid, review_floor)
        dup_entries.append({
            "record_id": d,
            "tier": tier,
            "calibrated_prob": (v or {}).get("calibrated_prob"),
            "cosine": ((v or {}).get("signals") or {}).get("cosine"),
            "certificate_passed": bool(((v or {}).get("certificate") or {}).get("passed")),
        })

    surfaced = [e for e in dup_entries if e["tier"] in _DEDUP_ACTIONABLE_TIERS]
    dropped = [e["record_id"] for e in dup_entries if e["tier"] == "distinct"]
    cluster_tier = _dedup_cluster_tier([e["tier"] for e in surfaced])

    if cluster_tier == "T-MID":
        actionable, granularity, defer_to = True, "plan", None
    elif cluster_tier == "T-LOW":
        actionable, granularity, defer_to = True, "per-record", None
    elif cluster_tier == "T-HIGH":
        actionable, granularity, defer_to = False, "deferred", "ENC-TSK-I09"
    else:
        actionable, granularity, defer_to = False, "none", None

    return {
        "cluster_id": cluster_id,
        "record_type": rtype,
        "project_id": project_id,
        "canonical": canonical,
        "cluster_tier": cluster_tier,
        "actionable": actionable,
        "granularity": granularity,
        "defer_to": defer_to,
        "duplicates": surfaced,
        "dropped_distinct": dropped,
        "excluded": False,
    }


def _handle_dedup_propose(project_id: str, body: Dict) -> Dict:
    """op=propose: pure, mutation-free tier derivation over I05 clusters + I06 verdicts."""
    clusters = body.get("clusters")
    if not isinstance(clusters, list):
        return _error(400, "Field 'clusters' (list of I05 cluster objects) is required.")
    verdicts = body.get("verdicts") or []
    if not isinstance(verdicts, list):
        return _error(400, "Field 'verdicts' must be a list of I06 verdict objects.")
    try:
        tau_mid = float(body.get("tau_mid", _DEDUP_TAU_MID))
        review_floor = float(body.get("review_floor", _DEDUP_REVIEW_FLOOR))
    except (TypeError, ValueError):
        return _error(400, "tau_mid and review_floor must be numeric.")
    if not (0.0 <= review_floor <= tau_mid <= 1.0):
        return _error(400, "Require 0 <= review_floor <= tau_mid <= 1.")

    vindex: Dict[Tuple[str, str], Dict] = {}
    for v in verdicts:
        a, b = v.get("a"), v.get("b")
        if a and b:
            vindex[_dedup_pair_key(a, b)] = v

    proposals = [_dedup_build_proposal(c, vindex, tau_mid, review_floor) for c in clusters]
    counts = {"T-MID": 0, "T-LOW": 0, "T-HIGH_deferred": 0, "excluded": 0, "not_actionable": 0}
    for p in proposals:
        if p.get("excluded"):
            counts["excluded"] += 1
        elif p.get("cluster_tier") == "T-MID":
            counts["T-MID"] += 1
        elif p.get("cluster_tier") == "T-LOW":
            counts["T-LOW"] += 1
        elif p.get("cluster_tier") == "T-HIGH":
            counts["T-HIGH_deferred"] += 1
        else:
            counts["not_actionable"] += 1

    return _response(200, {
        "success": True,
        "project_id": project_id,
        "tau_mid": tau_mid,
        "review_floor": review_floor,
        "proposal_count": len(proposals),
        "counts": counts,
        "proposals": proposals,
        "note": ("Propose-only (mutation-free). Cross-type/cross-project clusters are never "
                 "surfaced. T-HIGH is deferred to ENC-TSK-I09 auto-merge and not actionable here. "
                 "Approve T-MID (whole-cluster plan) or T-LOW (whole-or-per-record) via op=approve "
                 "(io Cognito session only)."),
    })


def _handle_dedup_approve(project_id: str, body: Dict, claims: Optional[Dict]) -> Dict:
    """op=approve: io-Cognito-gated execution of soft supersession (§7/§8).

    The agent/internal-key path is rejected — this surface records io's approval
    signal and only then writes. Each approved duplicate is superseded into the
    canonical by reusing the I07 `superseded-by` primitive (precheck + idempotent
    edge migration + evidence freeze + reversibility). Per-record failures (e.g.
    an evidence-orphan 409) are surfaced for human adjudication, never auto-forced.
    """
    # io-approval gate — never let the agent/internal-key self-authorize a merge.
    if not _is_human_request(claims):
        return _error(403, "Dedup supersession approval requires io Cognito authority (PWA session). "
                           "The internal-key/agent path cannot self-authorize a merge "
                           "(ENC-TSK-I08 io-gate; DOC-DF651F07D5C2 §8).")

    canonical_id = str(body.get("canonical_id", "")).strip().upper()
    superseded_ids = body.get("superseded_ids")
    tier = str(body.get("tier", "")).strip().upper()
    cluster_id = str(body.get("cluster_id", "")).strip()

    if not canonical_id:
        return _error(400, "Field 'canonical_id' is required.")
    if not isinstance(superseded_ids, list) or not superseded_ids:
        return _error(400, "Field 'superseded_ids' (non-empty list) is required.")
    superseded_ids = [str(s).strip().upper() for s in superseded_ids if str(s).strip()]
    if not superseded_ids:
        return _error(400, "superseded_ids contained no usable record ids.")
    if canonical_id in superseded_ids:
        return _error(400, "canonical_id must not appear in superseded_ids.")
    if len(set(superseded_ids)) != len(superseded_ids):
        return _error(400, "superseded_ids must be unique.")
    # I08 actions only T-MID / T-LOW. T-HIGH auto-merge is ENC-TSK-I09 (flag-gated).
    if tier not in ("T-MID", "T-LOW"):
        return _error(400, "Field 'tier' must be 'T-MID' or 'T-LOW'. T-HIGH auto-merge is "
                           "ENC-TSK-I09's flag-gated arc-walker, not actionable via this surface.")
    # Hard floor: never act on a cross-type set (§4.0). Same-project is enforced
    # per-pair by _supersede_precheck (which reads the records).
    homo, htype = _dedup_homogeneous([canonical_id] + superseded_ids)
    if not homo:
        return _error(400, "Cross-type supersession is a category error (§4.0): canonical and every "
                           "superseded_id must share record_type. Nothing actioned.")
    if htype not in _SUPERSEDABLE_TYPES:
        return _error(400, f"Supersession applies to {sorted(_SUPERSEDABLE_TYPES)} records only "
                           f"(got {htype}).")

    approver = _human_actor(claims)
    reason_extra = str(body.get("reason", "")).strip()
    write_source = body.get("write_source", {})

    results: List[Dict] = []
    superseded_count = 0
    for b_id in superseded_ids:
        reason = (f"io-approved dedup supersession (ENC-TSK-I08; tier={tier}"
                  + (f"; cluster={cluster_id}" if cluster_id else "")
                  + f"; approver={approver})")
        if reason_extra:
            reason = f"{reason}. {reason_extra}"
        resp = _handle_create_relationship(project_id, {
            "source_id": b_id,
            "target_id": canonical_id,
            "relationship_type": "superseded-by",
            "reason": reason,
            "provenance": "human",
            "write_source": write_source,
        })
        status_code = resp.get("statusCode")
        try:
            payload = json.loads(resp.get("body") or "{}")
        except (ValueError, TypeError):
            payload = {}
        ok = status_code in (200, 201)
        if ok:
            superseded_count += 1
        results.append({
            "superseded_id": b_id,
            "status_code": status_code,
            "ok": ok,
            "idempotent": bool(payload.get("idempotent") or (payload.get("supersession") or {}).get("idempotent")),
            "supersession": payload.get("supersession"),
            "detail": payload.get("error"),
        })

    return _response(200, {
        "success": True,
        "project_id": project_id,
        "canonical_id": canonical_id,
        "cluster_id": cluster_id or None,
        "tier": tier,
        "approved_by": approver,
        "requested_count": len(superseded_ids),
        "superseded_count": superseded_count,
        "rejected_count": len(superseded_ids) - superseded_count,
        "results": results,
        "note": ("Soft, reversible supersession via the ENC-TSK-I07 superseded-by op "
                 "(idempotent edge migration + evidence freeze). Per-record failures "
                 "(e.g. evidence-orphan 409) are surfaced for human adjudication, not forced."),
    })


# ---------------------------------------------------------------------------
# ENC-TSK-I09 (Dedup P5): MECHANICAL arc-walker auto-merge for T-HIGH.
#
# The universal arc-walker auto-supersedes certificate-certified T-HIGH duplicate
# pairs WITHOUT a per-merge io gate — judgment has been proved away by the P2
# certainty model (DOC-DF651F07D5C2 §4/§8). io sovereignty is preserved in
# substance by four rails, all wired here:
#   1. Feature flag   — auto-merge stays DARK (shadow / propose-only) until io
#                       enables enable_dedup_auto_merge after the precision floor
#                       is certified. Disabled => evaluate + report, never write.
#   2. Kill switch    — dedup_auto_merge_kill_switch halts auto-walk INSTANTLY,
#                       checked before any eligibility evaluation or write.
#   3. Certificate    — every member must individually hold a passing certificate
#                       with precision LCB >= 0.999 against the CHOSEN canonical
#                       (direct pair only — no transitive chain-drag, §4.4).
#   4. Opt-out latch  — auto_walk_opt_out (ENC-FTR-111/H83) demotes a record to
#                       ATTESTATION; the walker skips it. An io walk-back of any
#                       auto-merge latches it (see _revert_supersession).
# Every executed merge streams to the io-reviewable audit feed (EventBridge
# record.dedup.auto_merged). Supersession itself is the soft, reversible ENC-TSK-I07
# primitive — no auto-merge is ever destructive.
#
# Invoked via POST /{project}/dedup-review op=auto-merge (tracker:write). The merge
# is mechanical, NOT io-approved, so — unlike op=approve — it does NOT require an io
# Cognito session; it is gated by flag + kill switch + per-pair certificate instead.
# ---------------------------------------------------------------------------

def _dedup_auto_merge_cluster(project_id: str, cluster: Dict,
                              verdict_index: Dict[Tuple[str, str], Dict],
                              lcb_floor: float, shadow: bool, body: Dict) -> Dict:
    """Evaluate (and, unless shadow, execute) the MECHANICAL auto-merge for one
    I05 cluster. Each duplicate is auto-superseded into the cluster's canonical iff
    it holds a direct passing certificate (LCB >= floor) AND is not opt-out latched."""
    cluster_id = cluster.get("cluster_id")
    canonical = str(cluster.get("canonical", "")).strip().upper()
    members = [str(m).strip().upper() for m in (cluster.get("members") or []) if str(m).strip()]
    base = {"cluster_id": cluster_id, "canonical": canonical,
            "merged_count": 0, "skipped_count": 0, "results": []}

    if not canonical or canonical not in members:
        return {**base, "excluded": True, "reason": "cluster missing a canonical member"}

    homo, htype = _dedup_homogeneous(members)
    if not homo or htype not in _SUPERSEDABLE_TYPES:
        return {**base, "excluded": True,
                "reason": (f"hard-floor excluded (record_type={htype or 'mixed'} not a same-type "
                           f"supersedable cluster; §4.0)")}

    results: List[Dict] = []
    merged = 0
    skipped = 0
    for d in members:
        if d == canonical:
            continue
        # Rail 3 — direct certificate against the CHOSEN canonical (no chain-drag, §4.4).
        v = verdict_index.get(_dedup_pair_key(canonical, d))
        ok, why = _dedup_auto_merge_cert_holds(v, lcb_floor)
        if not ok:
            skipped += 1
            results.append({"member": d, "action": "skipped", "reason": why})
            continue
        # Rail 4 — opt-out circuit breaker: latched => ATTESTATION, walker must skip (§6).
        latched, latch_err = _dedup_member_opt_out_latched(project_id, d)
        if latch_err:
            skipped += 1
            results.append({"member": d, "action": "skipped", "reason": latch_err})
            continue
        if latched:
            skipped += 1
            results.append({"member": d, "action": "skipped",
                            "reason": "auto_walk_opt_out latched — demoted to ATTESTATION (§6)"})
            continue
        cosine = ((v or {}).get("signals") or {}).get("cosine")
        prob = (v or {}).get("calibrated_prob")
        lcb = ((v or {}).get("certificate") or {}).get("precision_lcb")
        if shadow:
            # Rail 1 — flag disabled: report the proposed merge, write nothing.
            results.append({"member": d, "action": "would-merge",
                            "cosine": cosine, "calibrated_prob": prob, "precision_lcb": lcb,
                            "reason": "shadow mode (enable_dedup_auto_merge off): certificate holds; no write"})
            continue
        # MECHANICAL merge: soft, reversible supersession via the ENC-TSK-I07 primitive,
        # stamped with the arc-walker write_source so the audit feed + walk-back latch
        # detection (in _revert_supersession) are unambiguous.
        reason = (f"MECHANICAL arc-walker auto-merge (ENC-TSK-I09; T-HIGH certificate-certified, "
                  f"precision LCB >= {lcb_floor}"
                  + (f"; cluster={cluster_id}" if cluster_id else "") + ").")
        resp = _handle_create_relationship(project_id, {
            "source_id": d,
            "target_id": canonical,
            "relationship_type": "superseded-by",
            "reason": reason,
            "provenance": "system",
            "write_source": body.get("write_source", {}),
        })
        status_code = resp.get("statusCode")
        try:
            payload = json.loads(resp.get("body") or "{}")
        except (ValueError, TypeError):
            payload = {}
        if status_code in (200, 201):
            merged += 1
            _emit_auto_merge_event(project_id, htype, d, canonical, cluster_id, cosine, prob, lcb)
            results.append({
                "member": d, "action": "auto-merged", "status_code": status_code,
                "idempotent": bool(payload.get("idempotent")
                                   or (payload.get("supersession") or {}).get("idempotent")),
                "supersession": payload.get("supersession"),
                "cosine": cosine, "calibrated_prob": prob, "precision_lcb": lcb,
            })
        else:
            # An evidence-orphan 409 (or any per-member failure) is surfaced, never forced.
            skipped += 1
            results.append({"member": d, "action": "failed", "status_code": status_code,
                            "detail": payload.get("error")})

    return {"cluster_id": cluster_id, "canonical": canonical, "record_type": htype,
            "excluded": False, "merged_count": merged, "skipped_count": skipped, "results": results}


def _handle_dedup_auto_merge(project_id: str, body: Dict, claims: Optional[Dict]) -> Dict:
    """op=auto-merge: the MECHANICAL T-HIGH arc-walker (DOC-DF651F07D5C2 §P5).

    Gated by kill switch (instant halt) + feature flag (dark-until-certified shadow)
    + per-pair certificate (precision LCB >= 0.999, direct against canonical) +
    opt-out latch. Soft, reversible supersession; every executed merge streams to the
    io audit feed. Not io-approved (mechanical), so no Cognito gate — the rails are the
    governance, not a per-merge keystroke."""
    # Rail 2 — global kill switch, checked FIRST: halt instantly, evaluate nothing.
    if _dedup_auto_merge_kill_switch():
        return _response(200, {
            "success": True, "project_id": project_id, "halted": True, "kill_switch": True,
            "enabled": _dedup_auto_merge_enabled(), "merged_count": 0, "skipped_count": 0,
            "clusters": [],
            "note": ("Global kill switch (dedup_auto_merge_kill_switch) engaged — arc-walker "
                     "auto-merge halted instantly (DOC-DF651F07D5C2 §8). No records superseded."),
        })

    # Earned-precision discipline: the floor may be RAISED but never lowered below 0.999.
    try:
        lcb_floor = float(body.get("precision_lcb_floor", _DEDUP_CERT_PRECISION_LCB_FLOOR))
    except (TypeError, ValueError):
        return _error(400, "precision_lcb_floor must be numeric.")
    if lcb_floor < _DEDUP_CERT_PRECISION_LCB_FLOOR:
        return _error(400, (f"precision_lcb_floor may not be lowered below the earned-precision floor "
                            f"{_DEDUP_CERT_PRECISION_LCB_FLOOR} (DOC-DF651F07D5C2 §4.3). "
                            f"Auto-walk is earned by measured precision, not asserted."))

    clusters = body.get("clusters")
    if not isinstance(clusters, list):
        return _error(400, "Field 'clusters' (list of I05 cluster objects) is required.")
    verdicts = body.get("verdicts") or []
    if not isinstance(verdicts, list):
        return _error(400, "Field 'verdicts' must be a list of I06 verdict objects (carrying certificates).")

    vindex: Dict[Tuple[str, str], Dict] = {}
    for v in verdicts:
        a, b = v.get("a"), v.get("b")
        if a and b:
            vindex[_dedup_pair_key(a, b)] = v

    enabled = _dedup_auto_merge_enabled()
    shadow = not enabled  # Rail 1 — dark until the flag is enabled post-certification.

    # Force arc-walker attribution: the audit feed and the walk-back opt-out latch
    # (_revert_supersession) key off write_source == system:arc-walker. A caller cannot
    # spoof a different actor onto a mechanical merge.
    body["write_source"] = {"channel": ARC_WALKER_ACTOR, "provider": ARC_WALKER_ACTOR}

    cluster_results: List[Dict] = []
    merged_count = 0
    skipped_count = 0
    for cluster in clusters:
        cres = _dedup_auto_merge_cluster(project_id, cluster, vindex, lcb_floor, shadow, body)
        cluster_results.append(cres)
        merged_count += cres.get("merged_count", 0)
        skipped_count += cres.get("skipped_count", 0)

    return _response(200, {
        "success": True,
        "project_id": project_id,
        "enabled": enabled,
        "shadow": shadow,
        "kill_switch": False,
        "advanced_by": ARC_WALKER_ACTOR,
        "precision_lcb_floor": lcb_floor,
        "cluster_count": len(clusters),
        "merged_count": merged_count,
        "skipped_count": skipped_count,
        "clusters": cluster_results,
        "note": ((("SHADOW (enable_dedup_auto_merge off): proposed merges reported, nothing written. "
                   if shadow else
                   "Executed MECHANICAL auto-merges via the soft, reversible ENC-TSK-I07 superseded-by op; "
                   "each streamed to the io audit feed. "))
                 + "Every member individually held a passing certificate (precision LCB >= "
                   f"{lcb_floor}) against the chosen canonical — no transitive chain-drag. "
                   "Opt-out-latched records were skipped (ATTESTATION). A global kill switch can halt instantly."),
    })


# ---------------------------------------------------------------------------
# ENC-FTR-121 Ph1 / ENC-TSK-J68 — escalation request/read handlers
# ---------------------------------------------------------------------------

def _parse_escalation_target(target_record_id: str):
    """Resolve (record_type, sort_key, error) for an escalation target ID.

    Target IDs look like PREFIX-SEG-SEQ (e.g. ENC-TSK-J68); SEG resolves the
    record type via _ID_SEGMENT_TO_TYPE and must be an escalatable type.
    """
    parts = str(target_record_id or "").strip().split("-")
    if len(parts) < 3:
        return None, None, (
            "Field 'target_record_id' must look like PREFIX-SEG-SEQ "
            "(e.g. ENC-TSK-123)."
        )
    segment = parts[1].upper()
    record_type = _ID_SEGMENT_TO_TYPE.get(segment)
    if record_type is None or record_type not in _ESCALATION_TARGET_TYPES:
        return None, None, (
            f"target_record_id type '{segment}' is not escalatable. "
            "Allowed: task (TSK), issue (ISS), feature (FTR)."
        )
    return record_type, f"{record_type}#{target_record_id}", ""


# ---------------------------------------------------------------------------
# ENC-TSK-967 (DVP-PLN-013 E4-W1.2): the escalation entity generalised to the
# gate-card contract (tools/enceladus-mcp-server/parity/schema/gates.schema.json).
# Strictly additive (D9): legacy ESC records are read back as kind=escalation
# with F-10 defaults backfilled ON READ -- no data migration -- and every new
# request field is optional.
# ---------------------------------------------------------------------------
_GATE_DECISION_KINDS = (
    "acceptance", "reconciliation", "escalation", "tool_call",
    "limit", "security", "stale_lock",
)
_GATE_TELEMETRY_KINDS = ("drift", "notice")
_GATE_KINDS = set(_GATE_DECISION_KINDS) | set(_GATE_TELEMETRY_KINDS)
_GATE_RISKS = ("low", "medium", "high", "critical")
_GATE_STATES = ("pending", "snoozed", "decided", "expired", "superseded")
_GATE_DECISION_ON_EXPIRE = ("deny", "regenerate")
_GATE_EXPIRY_MAX_SECONDS = 30 * 86400  # F-10 hard max (spec s1.1 expiry_rules)
_GATE_TTL_72H = 72 * 3600
_GATE_TTL_24H = 24 * 3600
_GATE_TTL_7D = 7 * 86400
# kind -> (default ttl seconds | None, default onExpire, default risk)
_GATE_KIND_DEFAULTS = {
    "acceptance": (_GATE_TTL_7D, "regenerate", "medium"),
    "reconciliation": (_GATE_TTL_7D, "regenerate", "medium"),
    "stale_lock": (_GATE_TTL_7D, "regenerate", "low"),
    "escalation": (_GATE_TTL_72H, "deny", "high"),
    "tool_call": (_GATE_TTL_72H, "deny", "high"),
    "security": (_GATE_TTL_72H, "deny", "critical"),
    "limit": (_GATE_TTL_24H, "deny", "medium"),
    "drift": (None, "auto_clear", "low"),
    "notice": (_GATE_TTL_7D, "auto_clear", "low"),
}
_GATE_MAX_CANDIDATES = 20
_GATE_MAX_EVIDENCE = 50


def _gate_now() -> "dt.datetime":
    """Clock for gate expiry decisions (separate from _now_z so tests can pin it)."""
    return dt.datetime.now(dt.timezone.utc)


def _gate_parse_ts(value: Any) -> Optional["dt.datetime"]:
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


def _gate_fmt(ts: "dt.datetime") -> str:
    return ts.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _gate_family(kind: str) -> str:
    return "telemetry" if kind in _GATE_TELEMETRY_KINDS else "decision"


def _gate_default_expires_at(kind: str, created_at: Any) -> Optional[str]:
    """F-10 default expiry: created_at + the kind's ttl (None for ttl-less kinds)."""
    ttl = _GATE_KIND_DEFAULTS.get(kind, _GATE_KIND_DEFAULTS["escalation"])[0]
    base = _gate_parse_ts(created_at)
    if ttl is None or base is None:
        return None
    return _gate_fmt(base + dt.timedelta(seconds=ttl))


def _escalation_expiry(record: Dict, now: Optional["dt.datetime"] = None) -> Dict[str, Any]:
    """Resolve {expiresAt, expired, onExpire} for an escalation record.

    FAIL-CLOSED: a decision-family record whose expiry cannot be established
    (unparsable stored expiresAt, or no stored expiresAt and an unparsable
    created_at) is treated as expired -- an unverifiable authorisation window
    never executes a call.
    """
    now = now or _gate_now()
    kind = str(record.get("kind") or "escalation")
    defaults = _GATE_KIND_DEFAULTS.get(kind, _GATE_KIND_DEFAULTS["escalation"])
    on_expire = str(record.get("onExpire") or defaults[1])
    raw = record.get("expiresAt")
    if not (isinstance(raw, str) and raw.strip()):
        raw = _gate_default_expires_at(kind, record.get("created_at"))
    expires = _gate_parse_ts(raw)
    if expires is None:
        return {
            "expiresAt": None,
            "expired": _gate_family(kind) == "decision" and defaults[0] is not None,
            "onExpire": on_expire,
        }
    return {"expiresAt": _gate_fmt(expires), "expired": now >= expires, "onExpire": on_expire}


def _escalation_gate_state(record: Dict, expiry: Dict[str, Any], now: "dt.datetime") -> str:
    status = record.get("status")
    if status == "expired" or (status == "requested" and expiry["expired"]):
        return "superseded" if expiry["onExpire"] == "regenerate" else "expired"
    if status == "requested":
        snoozed = _gate_parse_ts(record.get("snoozedUntil"))
        if snoozed is not None and snoozed > now:
            return "snoozed"
        return "pending"
    return "decided"


def _escalation_apply_gate_view(record: Dict) -> None:
    """Additively project the gate-card fields onto a deserialised escalation.

    Legacy ESC records (no `kind`) read back as kind=escalation with the F-10
    defaults; stored values always win over defaults. Backfilled field names
    are listed in `gateBackfilled` so a consumer can tell stored from derived.
    """
    now = _gate_now()
    kind = str(record.get("kind") or "escalation")
    defaults = _GATE_KIND_DEFAULTS.get(kind, _GATE_KIND_DEFAULTS["escalation"])
    backfilled = []
    if not record.get("kind"):
        backfilled.append("kind")
    record["kind"] = kind
    for name, value in (("family", _gate_family(kind)), ("risk", defaults[2]),
                        ("onExpire", defaults[1])):
        if not record.get(name):
            record[name] = value
            backfilled.append(name)
    if not record.get("expiresAt"):
        derived = _gate_default_expires_at(kind, record.get("created_at"))
        if derived:
            record["expiresAt"] = derived
            backfilled.append("expiresAt")
    target = str(record.get("target_record_id") or "")
    if target:
        if not record.get("subject"):
            # ENC-TSK-R50 / ENC-ISS-864: never expected_version (the filing-time pin). Pending
            # records get the live sync_version from _escalation_bind_live_subject.
            record["subject"] = {
                "record_id": target,
                "project": record.get("project_id") or "",
                "version": "",
            }
        if not record.get("evidence"):
            record["evidence"] = [{"label": "target", "ref": target}]
            backfilled.append("evidence")
    if not record.get("id") and record.get("item_id"):
        record["id"] = record["item_id"]
    if not record.get("createdAt") and record.get("created_at"):
        record["createdAt"] = record["created_at"]
    if not record.get("title") and record.get("mutation_type"):
        record["title"] = f"{record.get('mutation_type')} on {target}".strip()
    requested_by = record.get("requested_by")
    if not record.get("requestedBy") and isinstance(requested_by, dict):
        session = str(requested_by.get("session_id") or "")
        if session:
            record["requestedBy"] = session
    expiry = _escalation_expiry(record, now)
    record["state"] = _escalation_gate_state(record, expiry, now)
    if backfilled:
        record["gateBackfilled"] = backfilled


def _gate_list_project_ids() -> list:
    """All registered project ids (cross-project escalation list, ENC-ISS-773)."""
    ddb = _get_ddb()
    ids = []
    kwargs: Dict[str, Any] = {
        "TableName": PROJECTS_TABLE,
        "ProjectionExpression": "project_id",
    }
    while True:
        resp = ddb.scan(**kwargs)
        for raw in resp.get("Items", []):
            pid = (raw.get("project_id") or {}).get("S")
            if pid:
                ids.append(pid)
        last = resp.get("LastEvaluatedKey")
        if not last:
            break
        kwargs["ExclusiveStartKey"] = last
    return sorted(set(ids))


def _gate_csv(value: Any) -> list:
    return [part.strip() for part in str(value or "").split(",") if part.strip()]


def _gate_pick(body: Dict, *names):
    for name in names:
        if body.get(name) not in (None, ""):
            return body.get(name)
    return None


def _gate_producer_principals() -> Dict[str, set]:
    """Per-source producer allow-list (ENC-TSK-967 phase 2b).

    GATE_PRODUCER_PRINCIPALS='{"think": ["<principal>", ...], "vagamod": [...]}'.
    FAIL-CLOSED: unset, empty or malformed config yields an empty map, so every
    producer request is refused until the allow-list is configured.
    """
    raw = os.environ.get("GATE_PRODUCER_PRINCIPALS", "")
    try:
        parsed = json.loads(raw) if raw.strip() else {}
    except (ValueError, TypeError):
        return {}
    if not isinstance(parsed, dict):
        return {}
    return {
        str(src): {str(p).strip() for p in principals if str(p).strip()}
        for src, principals in parsed.items()
        if isinstance(principals, (list, tuple))
    }


import contextvars as _contextvars

# DVP-TSK-968: the recipe service files its publish/retire gates through the producer path
# under the internal principal "recipe-runner". It is honoured ONLY while the in-process
# context flag is set by _recipe_escalate; an HTTP caller claiming it is refused (403).
_INTERNAL_PRODUCER = _contextvars.ContextVar("internal_producer", default=None)
_INTERNAL_PRODUCER_PRINCIPALS = {"recipe-runner": "recipe"}


def _gate_resolve_producer(principal: str, source: Any):
    """Resolve (source, error) for a producer principal; error is a 403 message."""
    if principal in _INTERNAL_PRODUCER_PRINCIPALS and _INTERNAL_PRODUCER.get() == principal:
        return _INTERNAL_PRODUCER_PRINCIPALS[principal], None
    allow = _gate_producer_principals()
    matches = sorted(src for src, principals in allow.items() if principal in principals)
    if not matches:
        return None, "source_principal is not allow-listed for any producer source."
    if source not in (None, ""):
        if str(source) not in matches:
            return None, f"source_principal is not allow-listed for source '{source}'."
        return str(source), None
    if len(matches) > 1:
        return None, f"source_principal is allow-listed for several sources {matches}; pass 'source'."
    return matches[0], None


def _gate_is_producer_request(body: Dict) -> bool:
    """A request without mutation_type that carries a producer marker."""
    if str(body.get("mutation_type") or "").strip():
        return False
    return _gate_pick(body, "proposedCalls", "proposed_calls", "sourcePrincipal",
                      "source_principal", "source") is not None


_GATE_CALL_KEYS = {"capability", "mcpTool", "method", "path", "args", "annotations",
                   "ifMatch", "callHash"}


def _gate_validate_resolved_call(call: Any, where: str) -> Optional[str]:
    """Shape-check one ResolvedCall (gates.schema.json). The hash is not recomputed here."""
    if not isinstance(call, dict):
        return f"{where} must be an object."
    extra = sorted(set(call) - _GATE_CALL_KEYS)
    if extra:
        return f"{where} has unknown fields {extra}."
    for name in ("capability", "path", "ifMatch"):
        if not (isinstance(call.get(name), str) and call[name].strip()):
            return f"{where}.{name} must be a non-empty string."
    if call.get("method") not in ("POST", "PUT", "PATCH", "DELETE"):
        return f"{where}.method must be one of POST, PUT, PATCH, DELETE."
    if not isinstance(call.get("args"), dict) or not isinstance(call.get("annotations"), dict):
        return f"{where}.args and {where}.annotations must be objects."
    import re as _re
    if not (isinstance(call.get("callHash"), str) and _re.fullmatch(r"[0-9a-f]{64}", call["callHash"])):
        return f"{where}.callHash must be a lowercase sha256 hex digest."
    return None


def _gate_validate_actions(proposed: Any, candidates: Any) -> Optional[str]:
    if proposed is not None:
        if not isinstance(proposed, list) or not proposed or len(proposed) > _GATE_MAX_CANDIDATES:
            return f"Field 'proposedCalls' must be a list of 1..{_GATE_MAX_CANDIDATES} resolved calls."
        for idx, call in enumerate(proposed):
            err = _gate_validate_resolved_call(call, f"proposedCalls[{idx}]")
            if err:
                return err
    for idx, cand in enumerate(candidates or []):
        if cand.get("call") is not None:
            err = _gate_validate_resolved_call(cand["call"], f"candidates[{idx}].call")
            if err:
                return err
    return None


def _escalation_gate_request_fields(body: Dict, now: "dt.datetime", allow_telemetry: bool = False):
    """Validate the optional gate-card fields of escalation.request.

    Returns (fields, error). Every field is optional; legacy requests (no
    gate fields) resolve to kind=escalation with the F-10 defaults. Camel-case
    names are canonical; snake_case aliases are accepted for MCP ergonomics.
    """
    def pick(*names):
        for name in names:
            if body.get(name) not in (None, ""):
                return body.get(name)
        return None

    kind = str(pick("kind") or "escalation").strip()
    if kind not in _GATE_KINDS:
        return None, f"Invalid kind '{kind}'. Allowed: {sorted(_GATE_KINDS)}."
    family = _gate_family(kind)
    supplied_family = pick("family")
    if supplied_family is not None and str(supplied_family) != family:
        return None, f"family '{supplied_family}' contradicts kind '{kind}' (family is {family})."
    if family == "telemetry" and not allow_telemetry:
        return None, (
            f"Telemetry kind '{kind}' carries no proposed action and is not "
            "accepted by escalation.request."
        )
    ttl, default_on_expire, default_risk = _GATE_KIND_DEFAULTS[kind]

    risk = str(pick("risk") or default_risk).strip()
    if risk not in _GATE_RISKS:
        return None, f"Invalid risk '{risk}'. Allowed: {list(_GATE_RISKS)}."
    on_expire = str(pick("onExpire", "on_expire") or default_on_expire).strip()
    allowed_on_expire = _GATE_DECISION_ON_EXPIRE + (("auto_clear",) if family == "telemetry" else ())
    if on_expire not in allowed_on_expire:
        return None, f"Invalid onExpire '{on_expire}'. Allowed: {list(allowed_on_expire)}."

    expires_raw = pick("expiresAt", "expires_at")
    if expires_raw is None:
        expires = now + dt.timedelta(seconds=ttl) if ttl is not None else None
    else:
        expires = _gate_parse_ts(expires_raw)
        if expires is None:
            return None, "Field 'expiresAt' must be an ISO-8601 timestamp."
        if expires <= now:
            return None, "Field 'expiresAt' is already in the past."
        if (expires - now).total_seconds() > _GATE_EXPIRY_MAX_SECONDS:
            return None, "Field 'expiresAt' exceeds the 30d hard maximum (F-10)."

    snoozed_raw = pick("snoozedUntil", "snoozed_until")
    snoozed = None
    if snoozed_raw is not None:
        snoozed = _gate_parse_ts(snoozed_raw)
        if snoozed is None:
            return None, "Field 'snoozedUntil' must be an ISO-8601 timestamp."
        if expires is not None and snoozed > expires:
            return None, "Field 'snoozedUntil' must be <= expiresAt (snooze never extends expiry)."

    candidates = pick("candidates")
    if candidates is not None:
        if not isinstance(candidates, list) or not candidates or len(candidates) > _GATE_MAX_CANDIDATES:
            return None, f"Field 'candidates' must be a list of 1..{_GATE_MAX_CANDIDATES} objects."
        seen = set()
        for cand in candidates:
            if not isinstance(cand, dict):
                return None, "Each candidate must be an object."
            cid = cand.get("id")
            if not (isinstance(cid, str) and cid.strip() and isinstance(cand.get("label"), str)
                    and cand["label"].strip()):
                return None, "Each candidate requires non-empty string 'id' and 'label'."
            if cid in seen:
                return None, f"Duplicate candidate id '{cid}'."
            seen.add(cid)

    evidence = pick("evidence")
    if evidence is not None:
        if not isinstance(evidence, list) or not evidence or len(evidence) > _GATE_MAX_EVIDENCE:
            return None, f"Field 'evidence' must be a list of 1..{_GATE_MAX_EVIDENCE} objects."
        for item in evidence:
            if not (isinstance(item, dict) and isinstance(item.get("label"), str)
                    and item["label"].strip() and isinstance(item.get("ref"), str)
                    and item["ref"].strip()):
                return None, "Each evidence item requires non-empty string 'label' and 'ref'."

    blast = pick("blastRadius", "blast_radius")
    if blast is not None:
        records = blast.get("records") if isinstance(blast, dict) else None
        stacks = blast.get("stacks") if isinstance(blast, dict) else None
        irreversible = blast.get("irreversible") if isinstance(blast, dict) else None
        if not (isinstance(records, int) and not isinstance(records, bool) and records >= 0
                and isinstance(stacks, list) and all(isinstance(x, str) for x in stacks)
                and isinstance(irreversible, bool)):
            return None, (
                "Field 'blastRadius' must be {records:int>=0, stacks:[str], irreversible:bool}."
            )

    return {
        "kind": kind,
        "family": family,
        "risk": risk,
        "onExpire": on_expire,
        "expiresAt": _gate_fmt(expires) if expires else "",
        "snoozedUntil": _gate_fmt(snoozed) if snoozed else "",
        "candidates": candidates,
        "evidence": evidence,
        "blastRadius": blast,
        "title": str(pick("title") or "").strip()[:200],
        "sourcePrincipal": str(pick("sourcePrincipal", "source_principal") or "").strip()[:200],
    }, None


def _escalation_event(event_type: str, actor: str, detail: Optional[Dict] = None,
                      guidance_note: str = "") -> Dict:
    """Build one §11.2 event object in DynamoDB attribute shape (append-only)."""
    event_attrs = {
        "event_type": _ser_s(event_type),
        "at": _ser_s(_now_z()),
        "actor": _ser_s(actor or "system"),
    }
    if detail:
        event_attrs["detail"] = _ser_s(json.dumps(detail, default=str))
    if guidance_note:
        event_attrs["guidance_note"] = _ser_s(guidance_note)
    return {"M": event_attrs}


def _escalation_public(item: Dict) -> Dict:
    """Deserialize an escalation item for API responses (payload back to JSON)."""
    record = _deser_item(item)
    raw_payload = record.get("payload")
    if isinstance(raw_payload, str):
        try:
            record["payload"] = json.loads(raw_payload)
        except (ValueError, TypeError):
            pass
    for gate_key in ("candidates", "evidence", "blastRadius", "proposedCalls", "subject"):
        raw_gate = record.get(gate_key)
        if isinstance(raw_gate, str):
            try:
                record[gate_key] = json.loads(raw_gate)
            except (ValueError, TypeError):
                pass
    for event in record.get("events") or []:
        raw_detail = event.get("detail") if isinstance(event, dict) else None
        if isinstance(raw_detail, str):
            try:
                event["detail"] = json.loads(raw_detail)
            except (ValueError, TypeError):
                pass
    _escalation_apply_gate_view(record)  # ENC-TSK-967: additive, read-time backfill
    return record


def _escalation_target_versions(target: Dict) -> Tuple[str, str]:
    """(sync_version, version_seq) of a deserialised target record as strings, "" when absent.

    sync_version is the per-record write counter decide compares (If-Match layer two);
    version_seq is the global sequence stamp tracker.get also shows, a different counter.
    """
    def _s(value: Any) -> str:
        return "" if value is None else str(value)
    return _s(target.get("sync_version")), _s(target.get("version_seq"))


def _escalation_bind_live_subject(record: Dict, project_id: str) -> None:
    """ENC-TSK-R50 AC1 / ENC-ISS-864: a pending card's subject.version is the target's live sync_version.

    Clients echo subject.version as the decide subject token, so it must be read now, not
    copied from the request. Only status=requested, tracker-targeted records are bound;
    producer gates (no target_record_id) keep their stored subject. View-only, best effort.
    """
    target_id = str(record.get("target_record_id") or "").strip()
    if record.get("status") != "requested" or not target_id:
        return
    _type, target_sk, target_err = _parse_escalation_target(target_id)
    if target_err:
        return
    try:
        raw = _get_ddb().get_item(
            TableName=DYNAMODB_TABLE,
            Key={"project_id": _ser_s(str(record.get("project_id") or project_id)),
                 "record_id": _ser_s(target_sk)},
            ConsistentRead=True,
        ).get("Item")
    except Exception as exc:
        logger.warning("escalation live subject read failed for %s: %s", target_id, exc)
        return
    sync_version, _seq = _escalation_target_versions(_deser_item(raw) if raw else {})
    subject = record.get("subject") if isinstance(record.get("subject"), dict) else {}
    record["subject"] = {
        **subject,
        "record_id": str(subject.get("record_id") or target_id),
        "project": str(subject.get("project") or record.get("project_id") or project_id),
        "version": sync_version,
    }


def _handle_escalation_request(project_id: str, body: Dict, hub: Optional[Dict] = None) -> Dict:
    """POST /{project}/escalation — governed escalation.request (§5.4).

    Validates the §11.1 envelope via the mutation-handler registry, mints an
    ENC-ESC id server-side, writes the item with status=requested, and appends
    the `requested` event. Malformed requests fail fast and write NOTHING —
    they never reach io's queue.
    """
    if not ENABLE_ESCALATION_PRIMITIVE:
        return _error(503, "Escalation primitive is disabled (enable_escalation_primitive).")

    if hub is not None:  # DVP-TSK-A17 part 2: derived principal, confined kinds, producer path only
        body, hub_err = _hub_prepare_producer_body(body, hub)
        if hub_err:
            return hub_err
        return _handle_escalation_produce(project_id, body, hub=hub)
    if _gate_is_producer_request(body):
        return _handle_escalation_produce(project_id, body)  # ENC-TSK-967 phase 2b
    if _gate_pick(body, "proposedCalls", "proposed_calls") is not None:
        return _error(400, "proposedCalls belongs to the producer API; it cannot be combined with mutation_type.")

    target_record_id = str(body.get("target_record_id") or "").strip()
    mutation_type = str(body.get("mutation_type") or "").strip()
    payload = body.get("payload")
    justification = str(body.get("justification") or "").strip()
    expected_version = str(body.get("expected_version") or "").strip()

    if not target_record_id:
        return _error(400, "Field 'target_record_id' is required.")
    handler = _ESCALATION_MUTATION_HANDLERS.get(mutation_type)
    if handler is None:
        return _error(
            400,
            f"Unknown mutation_type '{mutation_type}'. "
            f"Allowed: {sorted(_ESCALATION_MUTATION_HANDLERS)}.",
        )
    if not isinstance(payload, dict) or not payload:
        return _error(400, "Field 'payload' is required and must be a non-empty object.")
    if not justification:
        return _error(400, "Field 'justification' is required (free-text rationale for io).")

    target_type, target_sk, target_err = _parse_escalation_target(target_record_id)
    if target_err:
        return _error(400, target_err)

    requested_by_raw = body.get("requested_by")
    requested_by = requested_by_raw if isinstance(requested_by_raw, dict) else {}
    session_id = str(
        requested_by.get("session_id")
        or (body.get("write_source") or {}).get("provider")
        or ""
    ).strip()
    if not session_id:
        return _error(
            400,
            "Field 'requested_by.session_id' is required "
            "(server-minted ENC-SES session id).",
        )
    agent_type_id = str(requested_by.get("agent_type_id") or "").strip()
    sci_present = bool(requested_by.get("sci_present", False))

    validation_error = handler["validate_payload"](payload, target_type)
    if validation_error:
        return _error(400, validation_error)
    # ENC-TSK-T66-0A: a handler may also check the filing context (project, filing session) so a card
    # that could only fail at apply is refused here, before it reaches io's queue.
    request_check = handler.get("validate_request")
    if request_check is not None:
        try:
            request_error = request_check(project_id, payload, session_id)
        except SessionReadUnavailable:
            return _error(
                503, "the session could not be read; no card was filed",
                code="SESSION_READ_UNAVAILABLE", retryable=True,
            )
        if request_error:
            return _error(400, request_error)

    # ENC-TSK-967: optional gate-card fields (kind/risk/expiry/candidates/...).
    gate_fields, gate_err = _escalation_gate_request_fields(body, _gate_now())
    if gate_err:
        return _error(400, gate_err)
    set_gate_fields = handler.get("gate_fields")  # ENC-TSK-U34: a handler may own parts of its card
    if set_gate_fields is not None:
        gate_err = set_gate_fields(payload, gate_fields)
        if gate_err:
            return _error(400, gate_err)
    if gate_fields["sourcePrincipal"]:  # a claimed producer principal is always verified
        _src, principal_err = _gate_resolve_producer(gate_fields["sourcePrincipal"], body.get("source"))
        if principal_err:
            return _error(403, principal_err)

    # Target must exist — read fresh, never trust the caller's snapshot.
    ddb = _get_ddb()
    try:
        target_item = ddb.get_item(
            TableName=DYNAMODB_TABLE,
            Key={"project_id": _ser_s(project_id), "record_id": _ser_s(target_sk)},
            ConsistentRead=True,
        ).get("Item")
    except Exception as exc:
        logger.error("escalation target read failed: %s", exc)
        return _error(500, "Database read failed while validating target record.")
    if not target_item:
        return _error(404, f"Target record not found: {target_record_id}")

    # ENC-TSK-R50 AC3 / ENC-ISS-864: expected_version is the target's sync_version. Accepted
    # forms: "N", "sync_version:N" or the target's updated_at, all stored as given. The
    # version_seq that tracker.get shows is normalized to the sync_version; anything else
    # is stale and refused with nothing written. Omitted, the current sync_version is pinned.
    target = _deser_item(target_item)
    sync_version, version_seq = _escalation_target_versions(target)
    normalized_from = ""
    if sync_version:
        if not expected_version:
            expected_version = sync_version
        elif expected_version in (sync_version, f"sync_version:{sync_version}",
                                  str(target.get("updated_at") or "")):
            pass
        elif version_seq and expected_version == version_seq:
            expected_version, normalized_from = sync_version, "version_seq"
        else:
            return _error(
                409,
                f"expected_version '{expected_version}' does not match {target_record_id}: its "
                f"sync_version is {sync_version} (version_seq {version_seq or 'none'}). Re-read the "
                "record and file against the current version.",
                reason="expected_version_stale",
                current_sync_version=sync_version,
                current_version_seq=version_seq,
            )

    prefix = _get_project_prefix(project_id)
    if not prefix:
        return _error(404, f"Project '{project_id}' not found or has no prefix.")

    escalation_id = _next_record_id(project_id, prefix, "escalation")
    now = _now_z()
    item = {
        "project_id": _ser_s(project_id),
        "record_id": _ser_s(f"escalation#{escalation_id}"),
        "item_id": _ser_s(escalation_id),
        "record_type": _ser_s("escalation"),
        "write_kind": _ser_s("governed"),  # ENC-TSK-S47-0B
        "target_record_id": _ser_s(target_record_id),
        "target_record_type": _ser_s(target_type),
        "mutation_type": _ser_s(mutation_type),
        "payload": _ser_s(json.dumps(payload, default=str)),
        "justification": _ser_s(justification),
        "requested_by": {"M": {
            "session_id": _ser_s(session_id),
            "agent_type_id": _ser_s(agent_type_id),
            "sci_present": {"BOOL": sci_present},
        }},
        "status": _ser_s("requested"),
        "events": {"L": [_escalation_event(
            "requested",
            session_id,
            detail={"mutation_type": mutation_type, "target_record_id": target_record_id},
        )]},
        "created_at": _ser_s(now),
        "updated_at": _ser_s(now),
        "write_source": _build_write_source(body),
    }
    if expected_version:
        item["expected_version"] = _ser_s(expected_version)
    for gate_key in ("kind", "family", "risk", "onExpire", "expiresAt"):
        item[gate_key] = _ser_s(gate_fields[gate_key])
    for gate_key in ("snoozedUntil", "title", "sourcePrincipal"):
        if gate_fields[gate_key]:
            item[gate_key] = _ser_s(gate_fields[gate_key])
    for gate_key in ("candidates", "evidence", "blastRadius"):
        if gate_fields[gate_key] is not None:
            item[gate_key] = _ser_s(json.dumps(gate_fields[gate_key], default=str))

    try:
        ddb.put_item(
            TableName=DYNAMODB_TABLE,
            Item=item,
            ConditionExpression="attribute_not_exists(record_id)",
        )
    except Exception as exc:
        logger.error("escalation put_item failed: %s", exc)
        return _error(500, "Database write failed while creating escalation.")

    # ENC-TSK-J72 (§5.8): push io's email AFTER the durable write; never fails it.
    _notify_escalation_event(
        "requested", escalation_id, target_record_id, mutation_type,
        session_id, note=justification, project_id=project_id,
    )

    receipt_extra: Dict[str, Any] = {"expected_version": expected_version} if expected_version else {}
    if normalized_from:
        receipt_extra["expected_version_normalized_from"] = normalized_from
    return _response(201, {
        **receipt_extra,   # ENC-TSK-R50 AC3: what was pinned, and whether it was normalized
        "success": True,
        "escalation_id": escalation_id,
        "status": "requested",
        "target_record_id": target_record_id,
        "target_record_type": target_type,
        "mutation_type": mutation_type,
        "created_at": now,
        # ENC-TSK-967 additive gate-card fields (D9).
        "kind": gate_fields["kind"],
        "family": gate_fields["family"],
        "risk": gate_fields["risk"],
        "state": "snoozed" if gate_fields["snoozedUntil"] else "pending",
        "expiresAt": gate_fields["expiresAt"],
        "onExpire": gate_fields["onExpire"],
    })


# DVP-TSK-A17 part 2 (E4-R18): a HubExchange principal (Authorization: HubExchange <token>,
# minted by coordination_api POST /hub/exchange for an allow-listed human at an allow-listed
# issuer) may CREATE producer escalations. The source principal is DERIVED from the token's
# issuer name; it is never taken from the client. It is accepted ONLY on POST /{project}/escalation.
_HUB_PRODUCER_KINDS = frozenset({"tool_call", "reconciliation", "drift", "notice"})
_HUB_DEFAULT_PRODUCERS = {"vagamod-keycloak": "vagamod", "think-iograph": "think"}


def _hub_exchange_mod():
    try:
        from enceladus_shared import hub_exchange as hx
        return hx
    except Exception:  # noqa: BLE001 - layer without the module: hub path stays closed
        return None


def _hub_exchange_producers() -> Dict[str, str]:
    """HUB_EXCHANGE_PRODUCERS: {issuer name: producer principal}. Unset -> defaults; malformed -> {} (closed)."""
    raw = os.environ.get("HUB_EXCHANGE_PRODUCERS")
    if raw is None or not raw.strip():
        return dict(_HUB_DEFAULT_PRODUCERS)
    try:
        parsed = json.loads(raw)
    except (ValueError, TypeError):
        return {}
    if not isinstance(parsed, dict):
        return {}
    return {str(k): str(v).strip() for k, v in parsed.items() if isinstance(v, str) and v.strip()}


def _hub_token_from_event(event: Dict) -> Optional[str]:
    """The HubExchange token of the request, "" when the scheme has no token, None when absent."""
    hx = _hub_exchange_mod()
    if hx is None:
        auth = str((event.get("headers") or {}).get("authorization")
                   or (event.get("headers") or {}).get("Authorization") or "").strip()
        return "" if auth.lower().startswith("hubexchange") else None
    return hx.extract_hub_token(event.get("headers"))


def _authenticate_hub_exchange(token: str) -> Tuple[Optional[Dict], Optional[Dict]]:
    """Verify the hub token exactly as coordination_api does (HMAC, exp, issuer allow-list; human only)."""
    hx = _hub_exchange_mod()
    if hx is None:
        return None, _error(503, "Hub exchange is unavailable.")
    try:
        hub_claims = hx.verify_hub_token(token)
    except hx.HubExchangeError as exc:
        logger.warning("hub exchange rejected: %s", exc.reason)
        return None, _error(exc.status, exc.public_message)
    claims = hx.principal_claims(hub_claims)
    if not hx.is_human_hub_principal(claims):
        return None, _error(403, "Identity is not permitted.")
    return claims, None


def _hub_cors_override(event: Dict, resp: Dict) -> Dict:
    """Echo an allow-listed shell origin (and admit Authorization) on a hub-exchange response."""
    hx = _hub_exchange_mod()
    if hx is None:
        return resp
    origin = hx.cors_origin(event.get("headers"), {CORS_ORIGIN})
    if origin and origin != CORS_ORIGIN:
        headers = dict(resp.get("headers") or {})
        headers["Access-Control-Allow-Origin"] = origin
        headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
        headers["Vary"] = "Origin"
        resp = dict(resp, headers=headers)
    return resp


def _hub_prepare_producer_body(body: Dict, hub: Dict) -> Tuple[Optional[Dict], Optional[Dict]]:
    """(body, error): derive the source principal, confine the kinds, stamp the assurance evidence."""
    if not isinstance(body, dict):
        return None, _error(400, "Invalid JSON body.")
    derived = _hub_exchange_producers().get(str(hub.get("hub_source_name") or ""))
    if not derived:
        return None, _error(403, "The hub exchange issuer is not allow-listed as a producer.")
    claimed = str(_gate_pick(body, "sourcePrincipal", "source_principal") or "").strip()
    if claimed and claimed != derived:
        return None, _error(403, "source_principal does not match the exchanged identity's producer.")
    if str(body.get("mutation_type") or "").strip() or str(body.get("kind") or "").strip() not in _HUB_PRODUCER_KINDS:
        return None, _error(403, "A hub exchange principal may only create kinds "
                                 f"{sorted(_HUB_PRODUCER_KINDS)} (no escalation / mutation_type requests).")
    prepared = {k: v for k, v in body.items() if k not in ("sourcePrincipal", "source_principal")}
    prepared["source_principal"] = derived
    evidence = prepared.get("evidence")
    kept = [e for e in evidence if not (isinstance(e, dict) and str(e.get("label") or "").startswith("hub_exchange_"))] \
        if isinstance(evidence, list) else []
    kept.extend([
        {"label": "hub_exchange_issuer", "ref": str(hub.get("hub_source_name") or "")},
        {"label": "hub_exchange_auth_time", "ref": str(hub.get("auth_time"))},
        {"label": "hub_exchange_acr", "ref": str(hub.get("acr") or "none")},
    ])
    prepared["evidence"] = kept
    return prepared, None


def _handle_escalation_produce(project_id: str, body: Dict, hub: Optional[Dict] = None) -> Dict:
    """Producer API (ENC-TSK-967 phase 2b): escalation.request for external sources.

    think and vagamod post gate cards of any kind under a per-source principal
    (GATE_PRODUCER_PRINCIPALS). A decision-family card carries EXACTLY ONE of
    proposedCalls or candidates; telemetry kinds (drift, notice) carry neither.
    The principal check runs first (403) so an unlisted caller learns nothing
    about the validation rules. Legacy mutation_type requests never reach here.
    """
    principal = str(_gate_pick(body, "sourcePrincipal", "source_principal") or "").strip()
    if not principal:
        return _error(400, "Field 'source_principal' is required for producer requests.")
    source, principal_err = _gate_resolve_producer(principal, body.get("source"))
    if principal_err:
        return _error(403, principal_err)

    gate_fields, gate_err = _escalation_gate_request_fields(body, _gate_now(), allow_telemetry=True)
    if gate_err:
        return _error(400, gate_err)
    proposed = _gate_pick(body, "proposedCalls", "proposed_calls")
    candidates = gate_fields["candidates"]
    if gate_fields["family"] == "telemetry":
        if proposed is not None or candidates is not None:
            return _error(400, f"Telemetry kind '{gate_fields['kind']}' carries no proposed action "
                               "(neither proposedCalls nor candidates).")
    elif (proposed is None) == (candidates is None):
        return _error(400, "Exactly one of 'proposedCalls' or 'candidates' is required "
                           "for a decision-family producer request.")
    action_err = _gate_validate_actions(proposed, candidates)
    if action_err:
        return _error(400, action_err)
    subject = _gate_pick(body, "subject")
    if subject is not None and not (
            isinstance(subject, dict) and isinstance(subject.get("record_id"), str)
            and subject["record_id"].strip()):
        return _error(400, "Field 'subject' must be an object with a non-empty 'record_id'.")

    prefix = _get_project_prefix(project_id)
    if not prefix:
        return _error(404, f"Project '{project_id}' not found or has no prefix.")
    escalation_id = _next_record_id(project_id, prefix, "escalation")
    now = _now_z()
    kind = gate_fields["kind"]
    item = {
        "project_id": _ser_s(project_id),
        "record_id": _ser_s(f"escalation#{escalation_id}"),
        "item_id": _ser_s(escalation_id),
        "record_type": _ser_s("escalation"),
        "write_kind": _ser_s("governed"),  # ENC-TSK-S47-0B
        "source": _ser_s(source),
        "requested_by": {"M": {
            "session_id": _ser_s(principal),
            "agent_type_id": _ser_s(""),
            "sci_present": {"BOOL": False},
        }},
        "status": _ser_s("requested"),
        "events": {"L": [_escalation_event(
            "requested", principal,
            detail=dict({"kind": kind, "source": source, "source_principal": principal},
                        **({"initiated_by": str(hub.get("email") or ""),
                            "hub_source": str(hub.get("hub_source_name") or "")} if hub else {})),
        )]},
        "created_at": _ser_s(now),
        "updated_at": _ser_s(now),
        "write_source": _build_write_source(body),
    }
    if hub:
        item["initiated_by"] = _ser_s(str(hub.get("email") or ""))
        item["hub_source"] = _ser_s(str(hub.get("hub_source_name") or ""))
    justification = str(body.get("justification") or "").strip()
    if justification:
        item["justification"] = _ser_s(justification)
    for gate_key in ("kind", "family", "risk", "onExpire", "sourcePrincipal"):
        item[gate_key] = _ser_s(gate_fields[gate_key] or principal)
    if gate_fields["expiresAt"]:
        item["expiresAt"] = _ser_s(gate_fields["expiresAt"])
    for gate_key in ("snoozedUntil", "title"):
        if gate_fields[gate_key]:
            item[gate_key] = _ser_s(gate_fields[gate_key])
    for gate_key, value in (("candidates", candidates), ("evidence", gate_fields["evidence"]),
                            ("blastRadius", gate_fields["blastRadius"]),
                            ("proposedCalls", proposed), ("subject", subject)):
        if value is not None:
            item[gate_key] = _ser_s(json.dumps(value, default=str))
    try:
        _get_ddb().put_item(TableName=DYNAMODB_TABLE, Item=item,
                            ConditionExpression="attribute_not_exists(record_id)")
    except Exception as exc:
        logger.error("producer escalation put_item failed: %s", exc)
        return _error(500, "Database write failed while creating escalation.")
    _notify_escalation_event("requested", escalation_id,
                             (subject or {}).get("record_id", f"{source}:{kind}"), kind,
                             principal, note=justification or gate_fields["title"],
                             project_id=project_id)
    return _response(201, {
        "success": True, "escalation_id": escalation_id, "status": "requested",
        "created_at": now, "kind": kind, "family": gate_fields["family"],
        "risk": gate_fields["risk"],
        "state": "snoozed" if gate_fields["snoozedUntil"] else "pending",
        "expiresAt": gate_fields["expiresAt"] or None, "onExpire": gate_fields["onExpire"],
        "source": source, "sourcePrincipal": principal,
    })


def _handle_escalation_get(project_id: str, escalation_id: str) -> Dict:
    """GET /{project}/escalation/{id} — full escalation item (§5.4)."""
    if not ENABLE_ESCALATION_PRIMITIVE:
        return _error(503, "Escalation primitive is disabled (enable_escalation_primitive).")
    ddb = _get_ddb()
    try:
        item = ddb.get_item(
            TableName=DYNAMODB_TABLE,
            Key={
                "project_id": _ser_s(project_id),
                "record_id": _ser_s(f"escalation#{escalation_id}"),
            },
            ConsistentRead=True,
        ).get("Item")
    except Exception as exc:
        logger.error("escalation get_item failed: %s", exc)
        return _error(500, "Database read failed.")
    if not item:
        return _error(404, f"Escalation not found: {escalation_id}")
    escalation = _escalation_public(item)
    _escalation_bind_live_subject(escalation, project_id)   # ENC-TSK-R50 AC1
    return _response(200, {"success": True, "escalation": escalation})


# ---------------------------------------------------------------------------
# ENC-TSK-Q13 (O1.1) — value-based cursor codec for _handle_list_records.
#
# Same ENC-ISS-699 idea as the escalation-list cursor above (a boundary built
# from the last item actually RETURNED, never a raw DynamoDB
# LastEvaluatedKey), generalized to _handle_list_records' two query shapes:
#
#   "base" — KeyConditionExpression on project_id alone (base table; sort
#            key is record_id).
#   "gsi"  — KeyConditionExpression on project-type-index (project_id +
#            record_type); its ExclusiveStartKey must additionally carry the
#            base table's own primary key (project_id, record_id) per
#            DynamoDB's GSI-pagination contract, which is why record_type
#            (`t`) rides along on the gsi branch only.
#
# A cursor minted on one branch is meaningless key material on the other
# (different KeyConditionExpression, different required key attributes), so
# decoding validates the branch instead of silently reinterpreting it.
# ---------------------------------------------------------------------------

class ListCursorBranchMismatch(Exception):
    """A _handle_list_records next_cursor was minted for the other branch.

    ("base" table walk vs "gsi" project-type-index walk.) Raised by
    _decode_list_cursor; the route maps this to a 400, never a 500 or a
    silent reinterpretation against the wrong key schema.
    """


def _encode_list_cursor(item: Dict[str, Any], branch: str) -> str:
    """Encode a _handle_list_records next_cursor from the last RETURNED item.

    `item` is a plain (already-deserialized) record dict carrying at least
    project_id/record_id, plus record_type when branch == "gsi". Payload:
    {"b": branch, "p": project_id, "r": record_id, "t": record_type?}
    """
    if branch not in ("base", "gsi"):
        raise ValueError(f"Unknown list cursor branch: {branch!r}")
    import base64
    payload: Dict[str, Any] = {
        "b": branch,
        "p": item["project_id"],
        "r": item["record_id"],
    }
    if branch == "gsi":
        payload["t"] = item["record_type"]
    return base64.urlsafe_b64encode(
        json.dumps(payload).encode("utf-8")
    ).decode("ascii")


def _decode_list_cursor(
    token: str, branch: str, record_type: str = ""
) -> Dict[str, str]:
    """Decode + validate a _handle_list_records next_cursor.

    `branch` is the branch the *current* request would query ("base" or
    "gsi"). Raises ListCursorBranchMismatch when the token was minted on the
    other branch. Any other malformed-token failure (bad base64, bad JSON,
    missing keys) propagates as a plain exception — the route maps both
    cases to 400, never 500.

    ENC-TSK-Q13-0A review fix: `branch` alone ("base" vs "gsi") is not
    query-shape-granular enough on the gsi branch. Two gsi requests with
    different `type` filters both compare equal on branch (both "gsi"), so
    without this check a cursor minted under type=task and replayed under
    type=issue would decode as a match, then feed a decoded['t']=="task"
    ExclusiveStartKey.record_type into a Query whose
    ExpressionAttributeValues[':rtype'] is "issue" -- two different values
    in the same call, producing a falsely-exhausted, wrong page (or a raw
    ValidationException from real DynamoDB, masked into an opaque 500 by
    the route's generic except-Exception handler) instead of the documented
    400 CURSOR_BRANCH_MISMATCH. `record_type` is the CURRENT request's type
    filter; passing "" (the default, e.g. from the codec's own round-trip
    tests) skips this extra check and preserves prior behavior.
    """
    import base64
    cursor_obj = json.loads(
        base64.urlsafe_b64decode(token.encode("ascii")).decode("utf-8")
    )
    cursor_branch = cursor_obj["b"]
    if cursor_branch != branch:
        raise ListCursorBranchMismatch(
            f"next_cursor branch '{cursor_branch}' does not match this "
            f"query's branch '{branch}'"
        )
    decoded = {
        "b": cursor_branch,
        "p": str(cursor_obj["p"]),
        "r": str(cursor_obj["r"]),
    }
    if cursor_branch == "gsi":
        decoded["t"] = str(cursor_obj["t"])
        if record_type and decoded["t"] != record_type:
            raise ListCursorBranchMismatch(
                f"next_cursor record_type '{decoded['t']}' does not match "
                f"this query's record_type '{record_type}'"
            )
    return decoded


_ESCALATION_LIST_MAX_PAGES = 50  # ENC-ISS-699: bounded exhaustion guard,
# mirrors the tools/enceladus-mcp-server/server.py _TRACKER_LIST_MAX_EXHAUST_PAGES
# pattern (never walk LastEvaluatedKey unbounded).


def _handle_escalation_list(project_id: str, query_params: Dict) -> Dict:
    """GET /{project}/escalation — list with status/target/session filters (§5.4).

    ENC-ISS-699: the prior version queried once, kept at most `page_size`
    items, and returned no cursor at all -- a caller could never see past
    whatever fit in that single page (observed: total capped at 50 even
    though prod carries ~105 escalations).

    The cursor is a value-based (created_at, item_id) boundary, not a raw
    DynamoDB LastEvaluatedKey. Two bugs came from tying the cursor to the raw
    scan position instead of the returned/sorted page boundary:

      1. Whenever a single query() response already held more than
         `page_size` matching items *and* was DynamoDB's last page (no
         LastEvaluatedKey), the old code emitted no cursor at all -- the
         accumulate-then-truncate-to-page_size step silently dropped every
         item past the threshold with no way to ever reach it.
      2. Because results are re-sorted by created_at (globally, across
         accumulated raw pages) before truncation, a cursor built from the
         raw LastEvaluatedKey resumed the *unsorted* DynamoDB scan strictly
         after that key -- which can skip items that were already fetched
         in this call but sorted below the page_size cutoff, and are not
         positioned after the raw key in DynamoDB's own key order.

    A cursor built from the boundary values of the last item actually
    returned sidesteps both: the next call re-filters (`created_at`,
    `item_id`) strictly "after" that boundary in the same sort order used
    for truncation, so it can never skip an item regardless of how many raw
    DynamoDB pages or query() calls sit behind it. The raw-scan walk below is
    still bounded by _ESCALATION_LIST_MAX_PAGES per call purely to cap
    per-invocation DynamoDB cost; it is orthogonal to cursor correctness.
    """
    if not ENABLE_ESCALATION_PRIMITIVE:
        return _error(503, "Escalation primitive is disabled (enable_escalation_primitive).")

    status_filter = str(query_params.get("status") or "").strip()
    target_filter = str(query_params.get("target_record_id") or "").strip()
    session_filter = str(query_params.get("session_id") or "").strip()
    # ENC-TSK-967: derived-state and kind filters (comma lists) are applied
    # post-read because legacy records carry neither attribute.
    kind_filter = _gate_csv(query_params.get("kind"))
    state_filter = _gate_csv(query_params.get("state"))
    bad_kinds = [k for k in kind_filter if k not in _GATE_KINDS]
    if bad_kinds:
        return _error(400, f"Invalid kind filter {bad_kinds}. Allowed: {sorted(_GATE_KINDS)}")
    bad_states = [x for x in state_filter if x not in _GATE_STATES]
    if bad_states:
        return _error(400, f"Invalid state filter {bad_states}. Allowed: {list(_GATE_STATES)}")
    # ENC-ISS-773: project '*' / '_' or all_projects=true lists every project.
    cross_project = (
        project_id in ("*", "_")
        or str(query_params.get("all_projects") or "").strip().lower() in ("1", "true", "yes")
    )
    if status_filter and status_filter not in _ESCALATION_STATUSES:
        return _error(
            400,
            f"Invalid status filter '{status_filter}'. "
            f"Allowed: {sorted(_ESCALATION_STATUSES)}",
        )
    try:
        page_size = max(1, min(int(query_params.get("page_size", "50")), 200))
    except (TypeError, ValueError):
        page_size = 50
    cursor = str(query_params.get("next_cursor") or "").strip()

    after_created_at = None
    after_id = None
    if cursor:
        try:
            import base64
            cursor_obj = json.loads(
                base64.urlsafe_b64decode(cursor.encode("ascii")).decode("utf-8")
            )
            after_created_at = str(cursor_obj["after_created_at"])
            after_id = str(cursor_obj["after_id"])
        except Exception:
            return _error(400, "Invalid next_cursor")

    ddb = _get_ddb()
    key_values = {
        ":pid": _ser_s(project_id),
        ":esc_prefix": _ser_s("escalation#"),
    }
    filter_clauses = []
    expression_names = {}
    if status_filter:
        filter_clauses.append("#st = :status_filter")
        expression_names["#st"] = "status"
        key_values[":status_filter"] = _ser_s(status_filter)
    if target_filter:
        filter_clauses.append("target_record_id = :target_filter")
        key_values[":target_filter"] = _ser_s(target_filter)
    if session_filter:
        filter_clauses.append("requested_by.session_id = :session_filter")
        key_values[":session_filter"] = _ser_s(session_filter)
    if after_created_at is not None:
        # Sort order is (created_at, item_id) descending -- "after" the
        # boundary means strictly lower in that order.
        filter_clauses.append(
            "(created_at < :after_created_at OR "
            "(created_at = :after_created_at AND item_id < :after_id))"
        )
        key_values[":after_created_at"] = _ser_s(after_created_at)
        key_values[":after_id"] = _ser_s(after_id)

    kwargs: Dict[str, Any] = {
        "TableName": DYNAMODB_TABLE,
        "KeyConditionExpression": (
            "project_id = :pid AND begins_with(record_id, :esc_prefix)"
        ),
        "ExpressionAttributeValues": key_values,
    }
    if filter_clauses:
        kwargs["FilterExpression"] = " AND ".join(filter_clauses)
    if expression_names:
        kwargs["ExpressionAttributeNames"] = expression_names

    escalations = []
    last_key = None
    try:
        scan_projects = _gate_list_project_ids() if cross_project else [project_id]
        for scan_pid in scan_projects:
            key_values[":pid"] = _ser_s(scan_pid)
            kwargs.pop("ExclusiveStartKey", None)
            pages_fetched = 0
            while True:
                resp = ddb.query(**kwargs)
                for raw in resp.get("Items", []):
                    public = _escalation_public(raw)
                    if kind_filter and public.get("kind") not in kind_filter:
                        continue
                    if state_filter and public.get("state") not in state_filter:
                        continue
                    escalations.append(public)
                pages_fetched += 1
                page_last = resp.get("LastEvaluatedKey")
                if not page_last:
                    break
                # Cross-project: never stop early on size -- the global
                # (created_at, item_id) sort needs every project's items or the
                # cursor boundary could skip newer items in an unread project.
                if ((not cross_project and len(escalations) >= page_size)
                        or pages_fetched >= _ESCALATION_LIST_MAX_PAGES):
                    last_key = page_last
                    break
                kwargs["ExclusiveStartKey"] = page_last
    except Exception as exc:
        logger.error("escalation list query failed: %s", exc)
        return _error(500, "Database query failed.")

    escalations.sort(key=lambda esc: (esc.get("created_at", ""), esc.get("item_id", "")), reverse=True)
    truncated = len(escalations) > page_size
    visible = escalations[:page_size]
    for esc in visible:   # ENC-TSK-R50 AC1: pending rows only (one target read each)
        _escalation_bind_live_subject(esc, project_id)

    next_cursor = ""
    if truncated or last_key:
        boundary = visible[-1] if visible else None
        if boundary is not None:
            import base64
            cursor_payload = {
                "after_created_at": boundary.get("created_at", ""),
                "after_id": boundary.get("item_id", ""),
            }
            next_cursor = base64.urlsafe_b64encode(
                json.dumps(cursor_payload).encode("utf-8")
            ).decode("ascii")

    payload: Dict[str, Any] = {
        "success": True,
        "escalations": visible,
        "count": len(visible),
    }
    if next_cursor:
        payload["next_cursor"] = next_cursor
    if cross_project:
        payload["scope"] = "all_projects"
        payload["projects_scanned"] = len(scan_projects)
    return _response(200, payload)


def _handle_escalation_sweep(project_id: str, body: Dict) -> Dict:
    """POST /{project}/escalation/sweep -- F-10 fail-closed expiry sweeper.

    Walks status=requested escalations whose (stored or backfilled) expiry has
    passed and moves them requested->expired (gate state expired for onExpire
    deny, superseded for onExpire regenerate) through the ordinary
    conditional FSM edge, appending the audit event. No applier is ever
    invoked. Project '*' / '_' sweeps every project. Idempotent: a record that
    lost the conditional write (decided concurrently) is skipped.
    """
    if not ENABLE_ESCALATION_PRIMITIVE:
        return _error(503, "Escalation primitive is disabled (enable_escalation_primitive).")
    actor = "system:escalation-expiry-sweeper"
    ddb = _get_ddb()
    swept = []
    scanned = 0
    try:
        project_ids = _gate_list_project_ids() if project_id in ("*", "_") else [project_id]
        for pid in project_ids:
            kwargs: Dict[str, Any] = {
                "TableName": DYNAMODB_TABLE,
                "KeyConditionExpression": "project_id = :pid AND begins_with(record_id, :esc_prefix)",
                "FilterExpression": "#st = :requested",
                "ExpressionAttributeNames": {"#st": "status"},
                "ExpressionAttributeValues": {
                    ":pid": _ser_s(pid),
                    ":esc_prefix": _ser_s("escalation#"),
                    ":requested": _ser_s("requested"),
                },
            }
            pages = 0
            while True:
                resp = ddb.query(**kwargs)
                for raw in resp.get("Items", []):
                    esc = _escalation_public(raw)
                    scanned += 1
                    expiry = _escalation_expiry(esc)
                    if not expiry["expired"]:
                        continue
                    to_status = "expired"
                    esc_id = str(esc.get("item_id") or "")
                    if _escalation_fsm_transition(
                        pid, esc_id, "requested", to_status, actor,
                        detail={"expiresAt": expiry["expiresAt"], "onExpire": expiry["onExpire"],
                                "kind": esc.get("kind")},
                    ):
                        swept.append({"project_id": pid, "escalation_id": esc_id,
                                      "status": to_status, "expiresAt": expiry["expiresAt"],
                                      "kind": esc.get("kind")})
                        _notify_escalation_event(
                            to_status, esc_id, str(esc.get("target_record_id") or ""),
                            str(esc.get("mutation_type") or ""), actor,
                            note=f"expired {expiry['expiresAt']} (onExpire={expiry['onExpire']})",
                            project_id=pid,
                        )
                pages += 1
                last = resp.get("LastEvaluatedKey")
                if not last or pages >= _ESCALATION_LIST_MAX_PAGES:
                    break
                kwargs["ExclusiveStartKey"] = last
    except Exception as exc:
        logger.error("escalation sweep failed: %s", exc)
        return _error(500, "Escalation expiry sweep failed.")
    return _response(200, {
        "success": True, "scanned": scanned, "swept_count": len(swept), "swept": swept,
    })


# DVP-TSK-B33: scheduled escalation expiry sweep. EventBridge rule
# EscalationExpirySweepRule (rate(15 minutes)) invokes this function with the
# constant input {"enceladus_task": "escalation_sweep"} -- the same dedicated-input
# convention as the recipe-run sweeper ({"recipe_run_sweep": true}). It runs the
# SAME sweep as POST /_/escalation/sweep over ALL projects as
# system:escalation-expiry-sweeper, so expired requested escalations move to
# expired without anyone calling the route. An API-shaped event (it carries
# requestContext) never takes this path.
_ESCALATION_SWEEP_TASK = "escalation_sweep"


def _is_escalation_scheduled_sweep(event: Any) -> bool:
    return (
        isinstance(event, dict)
        and event.get("enceladus_task") == _ESCALATION_SWEEP_TASK
        and "requestContext" not in event
    )


def _escalation_scheduled_sweep(event: Dict[str, Any]) -> Dict:
    """EventBridge rate(15 minutes): the all-projects _handle_escalation_sweep."""
    result = _handle_escalation_sweep("*", {})
    logger.info("scheduled escalation expiry sweep: status=%s", result.get("statusCode"))
    return result


# ---------------------------------------------------------------------------
# ENC-FTR-121 Ph2 / ENC-TSK-J69 — applyEscalatedMutation
#
# The SINGLE privileged code path that may write transitions the normal FSM
# forbids (DOC-5B888FCA43B8 §5.5, Tenet 2). Reachable only through the
# io-approval flow: the apply route no-ops unless the escalation is in
# status=approved with applied_at unset, and status=approved is writable
# ONLY by the Cognito-human approval route (Ph3/ENC-TSK-J70) — no MCP
# action, SCI token, or internal key can approve. Validators in
# _handle_update_field remain untouched and carry no bypass flags.
# ---------------------------------------------------------------------------

EVENT_DETAIL_TYPE_ESCALATION_APPLIED = "record.escalation.applied"


def _escalation_fsm_transition(project_id: str, escalation_id: str,
                               from_status: str, to_status: str, actor: str,
                               detail: Optional[Dict] = None,
                               extra_names: Optional[Dict] = None,
                               extra_values: Optional[Dict] = None,
                               extra_sets: Optional[list] = None,
                               require_not_applied: bool = False,
                               extra_events: Optional[list] = None) -> bool:
    """Conditionally walk the escalation FSM one edge, appending the §11.2 event.

    `extra_events` (ENC-TSK-P89): additional pre-built event dicts (ddb attribute
    shape, e.g. from `_escalation_event`) appended to the same `events` list in
    the same atomic write — used by the failed->applying retry path to record a
    "retry" history entry alongside the ordinary to_status event, without a
    second write and without disturbing the prior failure's audit trail.

    Returns False (without raising) when the ConditionExpression loses — the
    concurrent-applier no-op path of the §5.5 idempotency contract.
    """
    if to_status not in _ESCALATION_FSM.get(from_status, set()):
        raise ValueError(f"escalation FSM forbids {from_status}→{to_status}")
    now = _now_z()
    update_parts = [
        "#st = :to_status",
        "updated_at = :now",
        "#ev = list_append(if_not_exists(#ev, :empty), :event)",
        "write_kind = :wk",  # ENC-TSK-S47-0B
    ] + (extra_sets or [])
    names = {"#st": "status", "#ev": "events"}
    names.update(extra_names or {})
    event_list = [_escalation_event(to_status, actor, detail=detail)] + list(extra_events or [])
    values = {
        ":to_status": _ser_s(to_status),
        ":from_status": _ser_s(from_status),
        ":now": _ser_s(now),
        ":empty": {"L": []},
        ":event": {"L": event_list},
        ":wk": {"S": "governed"},
    }
    values.update(extra_values or {})
    condition = "#st = :from_status"
    if require_not_applied:
        condition += " AND attribute_not_exists(applied_at)"
    try:
        _get_ddb().update_item(
            TableName=DYNAMODB_TABLE,
            Key={
                "project_id": _ser_s(project_id),
                "record_id": _ser_s(f"escalation#{escalation_id}"),
            },
            UpdateExpression="SET " + ", ".join(update_parts),
            ConditionExpression=condition,
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
        )
        return True
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            return False
        raise


def _emit_escalation_applied_event(project_id: str, escalation: Dict,
                                   result_detail: Dict) -> None:
    """Best-effort audit-feed emission after a successful application."""
    detail = {
        "project_id": project_id,
        "event": "escalation_applied",
        "escalation_id": escalation.get("item_id"),
        "target_record_id": escalation.get("target_record_id"),
        "mutation_type": escalation.get("mutation_type"),
        "requested_by": (escalation.get("requested_by") or {}).get("session_id"),
        "approved_by": (escalation.get("approved_by") or {}).get("email")
        or (escalation.get("approved_by") or {}).get("sub"),
        "waived_fields": result_detail.get("waived_fields", []),
        "applied_at": _now_z(),
    }
    try:
        _get_events().put_events(Entries=[{
            "Source": EVENT_SOURCE,
            "DetailType": EVENT_DETAIL_TYPE_ESCALATION_APPLIED,
            "Detail": json.dumps(detail, default=str),
            "EventBusName": EVENT_BUS,
        }])
    except Exception as exc:
        logger.error("escalation applied audit event emit failed: %s", exc)


def _handle_escalation_apply(project_id: str, escalation_id: str, body: Dict) -> Dict:
    """POST /{project}/escalation/{id}/apply — applyEscalatedMutation (§5.5).

    Sequence: (1) approved-or-failed + applied_at-null guard; (2) conditional
    approved→applying OR failed→applying transition (the concurrency gate — a
    losing racer no-ops); (3) fresh target read; (4) expected_version drift was
    surfaced at approval time, proceed on io's informed approval; (5) registry
    handler apply — one atomic UpdateItem on the target; (6) provenance is
    stamped inside that same write; (7) applying→applied with applied_at +
    result. On handler exception: applying→failed with the error in result and
    no partial target write.

    ENC-TSK-P89: a prior failed apply is retryable — status='failed' with
    applied_at still unset re-drives through the same approved-path gate
    (failed→applying is now a legal FSM edge), incrementing retry_count and
    appending a 'retry' history event, without erasing the first failure's
    audit trail (its event + result are appended-to, never overwritten, until
    a new terminal transition lands).
    """
    if not ENABLE_ESCALATION_PRIMITIVE:
        return _error(503, "Escalation primitive is disabled (enable_escalation_primitive).")

    actor = str((body.get("write_source") or {}).get("provider") or "system")
    ddb = _get_ddb()
    try:
        raw = ddb.get_item(
            TableName=DYNAMODB_TABLE,
            Key={
                "project_id": _ser_s(project_id),
                "record_id": _ser_s(f"escalation#{escalation_id}"),
            },
            ConsistentRead=True,
        ).get("Item")
    except Exception as exc:
        logger.error("escalation apply read failed: %s", exc)
        return _error(500, "Database read failed.")
    if not raw:
        return _error(404, f"Escalation not found: {escalation_id}")

    escalation = _escalation_public(raw)
    status = escalation.get("status")
    if escalation.get("applied_at") or status == "applied":
        return _response(200, {
            "success": True, "no_op": True, "escalation_id": escalation_id,
            "status": "applied",
            "reason": "applied_at already set — exactly-once guard (§5.5 step 1)",
        })
    is_retry = status == "failed"
    if status != "approved" and not is_retry:
        return _error(409, (
            f"Escalation {escalation_id} is '{status}'. Apply "
            "applies only while status=approved or failed (applied_at unset). "
            "Only the Cognito-human approval flow can authorize application."
        ))

    # ENC-TSK-967 (F-10): FAIL-CLOSED expiry -- an expired escalation (stored or
    # backfilled expiresAt) is never applied, whatever its decision status.
    expiry = _escalation_expiry(escalation)
    if expiry["expired"]:
        return _response(410, {
            "success": False,
            "error": (
                f"Escalation {escalation_id} expired at {expiry['expiresAt']}; "
                "expired escalations cannot be applied (F-10 fail-closed). "
                "File a new escalation."
            ),
            "escalation_id": escalation_id,
            "state": "superseded" if expiry["onExpire"] == "regenerate" else "expired",
            "expiresAt": expiry["expiresAt"],
            "onExpire": expiry["onExpire"],
        })

    if not escalation.get("mutation_type"):
        return _error(409, "Producer escalation has no mutation_type; escalation.apply cannot execute its proposed calls.")
    handler = _ESCALATION_MUTATION_HANDLERS.get(str(escalation.get("mutation_type")))
    if handler is None or "apply" not in handler:
        return _error(500, f"No apply handler for mutation_type '{escalation.get('mutation_type')}'.")

    # Concurrency gate: exactly one applier wins approved→applying (or, for a
    # re-drive, failed→applying). The conditional write on the CURRENT status
    # value keeps this exactly-once even when two racing re-drives both fire.
    transition_kwargs: Dict[str, Any] = {
        "detail": {"target_record_id": escalation.get("target_record_id")},
        "require_not_applied": True,
    }
    if is_retry:
        transition_kwargs["extra_sets"] = [
            "retry_count = if_not_exists(retry_count, :zero) + :one",
        ]
        transition_kwargs["extra_values"] = {":zero": {"N": "0"}, ":one": {"N": "1"}}
        transition_kwargs["extra_events"] = [_escalation_event(
            "retry", actor,
            detail={"description": "re-drive after failed apply (ENC-TSK-P89)"},
        )]
    if not _escalation_fsm_transition(
        project_id, escalation_id, status, "applying", actor,
        **transition_kwargs,
    ):
        return _response(200, {
            "success": True, "no_op": True, "escalation_id": escalation_id,
            "reason": "concurrent applier holds the applying transition",
        })

    now = _now_z()
    target_type, target_sk, target_err = _parse_escalation_target(
        str(escalation.get("target_record_id") or ""))
    result_detail = None
    failure = ""
    if target_err:
        failure = target_err
    else:
        try:
            target_raw = ddb.get_item(
                TableName=DYNAMODB_TABLE,
                Key={"project_id": _ser_s(project_id), "record_id": _ser_s(target_sk)},
                ConsistentRead=True,
            ).get("Item")
            if not target_raw:
                failure = f"Target record not found: {escalation.get('target_record_id')}"
            else:
                result_detail = handler["apply"](project_id, escalation, _deser_item(target_raw))
        except Exception as exc:
            logger.error("escalation apply handler failed: %s", exc)
            failure = f"{type(exc).__name__}: {exc}"

    if failure:
        _escalation_fsm_transition(
            project_id, escalation_id, "applying", "failed", "system",
            detail={"error": failure},
            extra_sets=["#res = :result"],
            extra_names={"#res": "result"},
            extra_values={":result": _ser_value({"success": False, "error": failure})},
        )
        # ENC-TSK-J72 (§5.8 optional terminal notification): closure telemetry
        # for io without opening the PWA; same failure-isolation contract.
        _notify_escalation_event(
            "failed", escalation_id,
            str(escalation.get("target_record_id") or ""),
            str(escalation.get("mutation_type") or ""),
            str((escalation.get("requested_by") or {}).get("session_id") or ""),
            note=failure,
            project_id=project_id,
        )
        return _error(409, f"Escalation application failed (no partial write): {failure}")

    _escalation_fsm_transition(
        project_id, escalation_id, "applying", "applied", "system",
        detail=result_detail,
        extra_sets=["applied_at = :applied_at", "#res = :result"],
        extra_names={"#res": "result"},
        extra_values={
            ":applied_at": _ser_s(now),
            ":result": _ser_value({"success": True, **(result_detail or {})}),
        },
    )
    _emit_escalation_applied_event(project_id, escalation, result_detail or {})
    # ENC-TSK-J72 (§5.8 optional terminal notification): applied closure telemetry.
    _notify_escalation_event(
        "applied", escalation_id,
        str(escalation.get("target_record_id") or ""),
        str(escalation.get("mutation_type") or ""),
        str((escalation.get("requested_by") or {}).get("session_id") or ""),
        note=json.dumps(result_detail or {}, default=str)[:300],
        project_id=project_id,
    )
    return _response(200, {
        "success": True,
        "escalation_id": escalation_id,
        "status": "applied",
        "applied_at": now,
        "result": result_detail,
    })


# ---------------------------------------------------------------------------
# ENC-TSK-S96-0D (ENC-PLN-108 W1.4, ruling D-21): the lifecycle-stamp backfill route.
#
#   POST /api/v1/tracker/{project}/task/{id}/lifecycle-backfill
#
# This is the ONE governed route through which historical tasks are dated. It is a
# MARKER write: write_kind = "marker", no version_seq, and set-if-absent. Three
# properties make the roughly 7,878 writes invisible to the stream consumers, and
# each is load-bearing:
#
#   1. It touches first_checked_out_at, closed_at, closed_at_unknown and write_kind
#      ONLY. W1.3 (ENC-TSK-S96-0C) added exactly those three names to
#      PROJECTION_ONLY_ATTRS in opensearch_indexer, governance_audit and
#      convergence_telemetry, whose guard is a SUBSET test on the stream diff. The
#      moment this route also bumped updated_at, sync_version, history or
#      last_update_note, the diff would stop being a subset and every record would
#      re-enter those three pipelines in one burst. So it must not, and
#      _LBF_MARKER_ATTRS below is the single list a test holds both sides to.
#   2. It allocates no version_seq (so it never enters the feed delta) and it does
#      NOT use the sequencing fragment, which resets write_kind to "governed" and
#      would defeat the feed_publisher / graph_sync / appsync event-source filters.
#   3. It is set-if-absent (if_not_exists): a value already on the record -- a live
#      stamp from W1.1/W1.2, or a time io established through an escalation -- is
#      never replaced.
#
# How the W1.1 client guard stays intact. The W1.1 server-stamped-timestamp guard still
# rejects first_checked_out_at and closed_at with RESERVED_FIELD at create and at
# PATCH, untouched. This route is a different, server-side stamping path, and it is
# not a hole in that guard because it ACCEPTS NO TIMESTAMP FROM THE CLIENT AT ALL:
# the request names a record, the Lambda reads that record's own history and runs
# lifecycle_backfill itself, and a body that names any of the three attributes is
# refused with the same RESERVED_FIELD. A caller can therefore ask for a record to
# be dated; it cannot choose the date.
#
# Auth: internal API key only (a human Cognito session is refused -- io's route for
# fixing one record's date is an escalation), and when a scope map is configured the
# key must also carry tracker:backfill.
# ---------------------------------------------------------------------------
try:
    import lifecycle_backfill as _lifecycle_backfill
except ImportError:  # pragma: no cover - packaging guard; the route then answers 503
    _lifecycle_backfill = None

# The ONLY attributes the marker write may touch, besides write_kind. Mirrors
# PROJECTION_ONLY_ATTRS of the three W1.3 consumers (verified by test).
_LBF_MARKER_ATTRS = ("first_checked_out_at", "closed_at", "closed_at_unknown")
_LBF_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_LBF_ALLOWED_BODY_KEYS = frozenset({
    "backfill_run_id", "dry_run", "write_source", "governance_hash", "correlation_id",
})


def _lbf_marker_write_parts(to_set: Dict[str, Any], run_id: str, now: str):
    """(UpdateExpression, ExpressionAttributeValues) for the marker write.

    Contains write_kind and the attributes in ``to_set`` and nothing else -- no
    updated_at, sync_version, history, last_update_note, version_seq or feed_scope --
    and no ADD clause. Every attribute is if_not_exists.
    """
    assigns = ["write_kind = :lbf_wk"]
    values: Dict[str, Any] = {":lbf_wk": {"S": "marker"}}
    # One loop, one spelling: every stamp is if_not_exists, so a value already on the record
    # (a live W1.1/W1.2 stamp, or a time io set through an escalation) is never replaced.
    for attr, token in (("first_checked_out_at", ":lbf_fco"), ("closed_at", ":lbf_cat"),
                        ("closed_at_unknown", ":lbf_cau")):
        if attr not in to_set:
            continue
        assigns.append(f"{attr} = if_not_exists({attr}, {token})")
        if attr == "closed_at_unknown":
            values[token] = _ser_value(
                _lifecycle_backfill.marker_value(to_set[attr], run_id, now))
        else:
            values[token] = {"S": to_set[attr]}
    return "SET " + ", ".join(assigns), values


def _handle_lifecycle_backfill(project_id: str, record_type: str, record_id: str,
                               body: Dict, claims: Optional[Dict]) -> Dict:
    if _lifecycle_backfill is None:
        return _error(503, "lifecycle_backfill module is not packaged with this Lambda.")
    if (claims or {}).get("auth_mode") != "internal-key":
        return _error(403, "The lifecycle backfill route accepts an internal API key only.",
                      code="PERMISSION_DENIED")
    if record_type != "task":
        return _error(400, "The lifecycle backfill applies to tasks only.", field="record_type")
    if not isinstance(body, dict):
        return _error(400, "Invalid JSON body.")
    for attr in _LBF_MARKER_ATTRS:
        if attr in body:
            return _error(
                400,
                f"'{attr}' is derived by the server from the record's own history and must not be "
                f"supplied. A close time io establishes later goes through an escalation (ruling D-21).",
                code="RESERVED_FIELD", field=attr, reason="server_side_only",
                rule_citation="ENC-TSK-S96-0D / DOC-5E1E205FA664 ruling D-21",
            )
    unknown_keys = sorted(set(body) - _LBF_ALLOWED_BODY_KEYS)
    if unknown_keys:
        return _error(400, f"Unsupported body field(s): {unknown_keys}.", field=unknown_keys[0])
    run_id = str(body.get("backfill_run_id") or "").strip()
    if not _LBF_RUN_ID_RE.match(run_id):
        return _error(400, "backfill_run_id is required (1-64 chars of [A-Za-z0-9._:-]).",
                      field="backfill_run_id")
    dry_run = body.get("dry_run") is True

    try:
        raw = _get_record_raw(project_id, record_type, record_id)
    except Exception as exc:  # noqa: BLE001
        logger.error("[ERROR] lifecycle-backfill read failed for %s: %s", record_id, exc)
        return _error(500, "Database read failed. Please try again.")
    if raw is None:
        return _error(404, f"Record not found: {record_id}")
    record = _deser_item(raw)
    plan = _lifecycle_backfill.plan_lifecycle_stamps(record)
    to_set = plan["set"]
    now = _now_z()
    result: Dict[str, Any] = {
        "success": True, "record_id": record_id, "backfill_run_id": run_id,
        "write_kind": "marker", "version_seq_allocated": False,
        "checkout_class": plan["checkout_class"], "close_class": plan["close_class"],
        "flags": plan["flags"], "attributes_set": sorted(to_set),
    }
    for k in ("close_writer", "unknown_reason", "unknown_detail"):
        if k in plan:
            result[k] = plan[k]
    for k, v in to_set.items():
        if k != "closed_at_unknown":
            result[k] = v

    if not to_set:
        result["outcome"] = "noop"
        return _response(200, result)
    if dry_run:
        result["outcome"] = "dry_run"
        return _response(200, result)

    expr, values = _lbf_marker_write_parts(to_set, run_id, now)
    # Optimistic guard: the derivation above is only valid for the record as read.
    # Marker writes bump neither updated_at nor sync_version, so those two (plus
    # status) are exactly what a concurrent GOVERNED write would have moved. On a
    # mismatch nothing is written and the caller retries against the new record.
    cond = ["attribute_exists(record_id)", "#lbf_st = :lbf_seen_st"]
    names = {"#lbf_st": "status"}
    values[":lbf_seen_st"] = raw.get("status") or {"S": ""}
    for attr, token in (("updated_at", ":lbf_seen_upd"), ("sync_version", ":lbf_seen_sv")):
        if raw.get(attr) is not None:
            cond.append(f"{attr} = {token}")
            values[token] = raw[attr]
        else:
            cond.append(f"attribute_not_exists({attr})")
    try:
        _get_ddb().update_item(
            TableName=DYNAMODB_TABLE,
            Key=_build_key(project_id, record_type, record_id),
            UpdateExpression=expr,
            ConditionExpression=" AND ".join(cond),
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
        )
    except ClientError as exc:
        if _is_conditional_check_failed(exc):
            return _error(409, "The record changed while it was being read; nothing was written. Retry.",
                          code="RECORD_CHANGED", retryable=True)
        logger.error("[ERROR] lifecycle-backfill write failed for %s: %s", record_id, exc)
        return _error(500, "Database write failed.")
    logger.info("[SUCCESS] lifecycle-backfill %s run=%s set=%s", record_id, run_id, sorted(to_set))
    result["outcome"] = "written"
    return _response(200, result)


# ---------------------------------------------------------------------------
# Path parsing & routing
# ---------------------------------------------------------------------------

# Route patterns — order matters (most specific first)
_RE_PENDING_UPDATES = re.compile(r"^(?:/api/v1/tracker)?/pending-updates$")
_RE_DEDUP_REVIEW = re.compile(
    r"^(?:/api/v1/tracker)?/(?P<project>[a-z0-9_-]+)/dedup-review$"
)
_RE_ESCALATION = re.compile(
    r"^(?:/api/v1/tracker)?/(?P<project>[a-zA-Z0-9_*-]+)/escalation"
    r"(?:/(?P<id>[A-Za-z0-9_-]+)(?:/(?P<sub>apply))?)?$"
)
_RE_RECIPE = re.compile(
    r"^(?:/api/v1/tracker)?/(?P<project>[a-zA-Z0-9_-]+)/recipe"
    r"(?:/(?P<id>[A-Za-z0-9_-]+)(?:/(?P<sub>validate|publish-request|deprecate|apply))?)?$"
)
_RE_RELATIONSHIP = re.compile(
    r"^(?:/api/v1/tracker)?/(?P<project>[a-zA-Z0-9_-]+)/relationship$"
)
_RE_RECORD_SUB = re.compile(
    r"^(?:/api/v1/tracker)?/(?P<project>[a-zA-Z0-9_-]+)/(?P<type>task|issue|feature|lesson|plan|generation)/(?P<id>[A-Za-z0-9_-]+)/(?P<sub>log|checkout|acceptance-evidence|extend|lifecycle-backfill)$"
)
# ENC-TSK-Q10 / ENC-ISS-791: reserved project segment. GET /_/{type}/{id} asks the
# server to derive the owning project from the record id (projects table), so a
# client such as ELR needs zero prefix knowledge. Reads only -- every other
# method on '_' falls through to project validation and its 404.
PROJECT_SENTINEL = "_"

_RE_RECORD = re.compile(
    r"^(?:/api/v1/tracker)?/(?P<project>[a-zA-Z0-9_-]+)/(?P<type>task|issue|feature|lesson|plan|generation)/(?P<id>[A-Za-z0-9_-]+)$"
)
_RE_TYPE_COLLECTION = re.compile(
    r"^(?:/api/v1/tracker)?/(?P<project>[a-zA-Z0-9_-]+)/(?P<type>task|issue|feature|lesson|plan|generation)$"
)
_RE_PROJECT = re.compile(
    r"^(?:/api/v1/tracker)?/(?P<project>[a-zA-Z0-9_-]+)$"
)


# --- DVP-TSK-968 part A (DVP-FTR-106): recipe primitive wiring --------------------------
try:
    import recipe_service as _recipe_service
except ImportError:  # pragma: no cover - packaging guard
    _recipe_service = None

_RECIPE_JSON_FIELDS = frozenset({"definition", "history", "validation", "deprecation", "tags",
                                 "project_ids", "related_feature_ids", "recipe_ref", "inputs", "steps", "gate",
                                 "gate_history", "outputs", "error", "telemetry", "consumed_tokens", "compensations", "blocked"})
_RECIPE_REGISTRY_CACHE: Dict[str, Any] = {}


def _recipe_to_ddb(item: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    if item.get("record_kind") == "run" and not item.get("record_type"):
        # DVP-TSK-968 part D: stamp the stream-visible type so graph_sync / the AppSync feed classify runs.
        ref = item.get("recipe_ref") if isinstance(item.get("recipe_ref"), dict) else {}
        item = dict(item, record_type="recipe_run", item_id=item.get("run_id"),
                    title=f"{ref.get('recipe_id') or 'recipe'} run {item.get('run_id')}")
    for key, val in item.items():
        if val is None:
            continue
        if key in _RECIPE_JSON_FIELDS:
            out[key] = _ser_s(json.dumps(val, default=str, sort_keys=True))
        elif isinstance(val, bool):
            out[key] = {"BOOL": val}
        elif isinstance(val, (int, float)):
            out[key] = {"N": str(val)}
        else:
            out[key] = _ser_s(str(val))
    return out


def _recipe_from_ddb(raw: Dict[str, Any]) -> Dict[str, Any]:
    item = _deser_item(raw)
    for key in _RECIPE_JSON_FIELDS:
        if isinstance(item.get(key), str):
            try:
                item[key] = json.loads(item[key])
            except ValueError:
                pass
    return item


def _recipe_escalate(project_id: str, body: Dict[str, Any]):
    """File a hub gate as the internal producer principal recipe-runner (never reachable over HTTP)."""
    token = _INTERNAL_PRODUCER.set("recipe-runner")
    try:
        resp = _handle_escalation_produce(project_id, dict(body, source_principal="recipe-runner"))
    finally:
        _INTERNAL_PRODUCER.reset(token)
    try:
        parsed = json.loads(resp.get("body") or "{}")
    except (ValueError, TypeError):
        parsed = {}
    return int(resp.get("statusCode", 500)), parsed if isinstance(parsed, dict) else {}


def _recipe_context():
    ddb = _get_ddb()

    def get(project, sk):
        raw = ddb.get_item(TableName=DYNAMODB_TABLE, ConsistentRead=True,
                           Key={"project_id": _ser_s(project), "record_id": _ser_s(sk)}).get("Item")
        return _recipe_from_ddb(raw) if raw else None

    def put(project, item, if_absent=False, expect=None):
        kwargs: Dict[str, Any] = {}
        if if_absent:
            kwargs["ConditionExpression"] = "attribute_not_exists(record_id)"
        elif expect:
            attr, value = expect
            kwargs["ConditionExpression"] = "#rv = :rv"
            kwargs["ExpressionAttributeNames"] = {"#rv": attr}
            kwargs["ExpressionAttributeValues"] = {":rv": {"N": str(value)} if isinstance(value, (int, float)) else _ser_s(str(value))}
        try:
            ddb.put_item(TableName=DYNAMODB_TABLE, Item=_recipe_to_ddb(dict(item, project_id=project, write_kind="governed")), **kwargs)  # ENC-TSK-S47-0B: override any sticky marker read back with the item
            return True
        except Exception as exc:  # noqa: BLE001
            if "ConditionalCheckFailed" in str(exc):
                return False
            logger.error("recipe put_item failed: %s", exc)
            raise

    def query(project, prefix):
        kwargs: Dict[str, Any] = {
            "TableName": DYNAMODB_TABLE, "ConsistentRead": True,
            "KeyConditionExpression": "project_id = :p AND begins_with(record_id, :s)",
            "ExpressionAttributeValues": {":p": _ser_s(project), ":s": _ser_s(prefix)}}
        items: List[Dict[str, Any]] = []
        while True:
            resp = ddb.query(**kwargs)
            items.extend(_recipe_from_ddb(i) for i in resp.get("Items", []))
            if not resp.get("LastEvaluatedKey"):
                return items
            kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]

    def mint(project):
        prefix = _get_project_prefix(project)
        if not prefix:
            raise RuntimeError(f"Project '{project}' has no prefix.")
        return _next_record_id(project, prefix, "recipe")

    def registry():
        if "v" not in _RECIPE_REGISTRY_CACHE:
            _RECIPE_REGISTRY_CACHE["v"] = _recipe_service.load_registry()
        return _RECIPE_REGISTRY_CACHE["v"]

    def escalation(project, esc_id):
        raw = ddb.get_item(TableName=DYNAMODB_TABLE, ConsistentRead=True,
                           Key={"project_id": _ser_s(project), "record_id": _ser_s(f"escalation#{esc_id}")}).get("Item")
        if not raw:
            return None
        item = _deser_item(raw)
        if isinstance(item.get("subject"), str):
            try:
                item["subject"] = json.loads(item["subject"])
            except ValueError:
                item["subject"] = {}
        return item

    def active_runs(project, rec, version):
        live = 0
        for run in query(project, "recipe_run#"):
            ref = run.get("recipe_ref") or {}
            if (run.get("record_kind", "run") == "run" and ref.get("recipe_id") == rec and ref.get("version") == version
                    and run.get("status") not in ("completed", "failed", "cancelled", "expired")):
                live += 1
        return live

    return _recipe_service.RecipeContext(get=get, put=put, query=query, mint=mint, now=_now_z, registry=registry,
                                         escalate=_recipe_escalate, escalation=escalation,
                                         active_runs=active_runs)


# --- DVP-TSK-968 part B (DVP-FTR-106): recipe runs and the runner -------------------------
try:
    import recipe_run_service as _recipe_run_service
except ImportError:  # pragma: no cover - packaging guard
    _recipe_run_service = None

_RE_RECIPE_RUN = re.compile(
    r"^(?:/api/v1/tracker)?/(?P<project>[a-zA-Z0-9_-]+)/recipe-run"
    r"(?:/(?P<id>[A-Za-z0-9_-]+)(?:/(?P<sub>resume|cancel|apply))?)?$"
)


def _recipe_surface_env(surface: str) -> str:
    return "RECIPE_SURFACE_CREDENTIALS_" + re.sub(r"[^A-Z0-9]", "_", str(surface).upper()) + "_ARN"


def _recipe_surface_ready(surface: str) -> bool:
    return surface == "enceladus" or bool(os.environ.get(_recipe_surface_env(surface), "").strip())


def _recipe_surface_post(surface: str, call: Dict[str, Any], dry_run: bool) -> Dict[str, Any]:
    """External surface executor (io-finance, io-travel). No credentials ARN -> sanctioned fixture result."""
    arn = os.environ.get(_recipe_surface_env(surface), "").strip()
    if not arn:
        return {"ok": True, "result": {"fixture": True, "surface": surface, "action": call.get("action"),
                                       "arguments": call.get("arguments"), "dry_run": True}}
    try:
        import boto3 as _boto3
        import urllib.request as _urlreq
        secret = json.loads(_boto3.client("secretsmanager").get_secret_value(SecretId=arn)["SecretString"])
        req = _urlreq.Request(
            str(secret["url"]), method="POST",
            data=json.dumps({"action": call.get("action"), "arguments": call.get("arguments"), "dry_run": bool(dry_run),
                             "idempotency_key": call.get("idempotency_key")}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + str(secret.get("token", ""))})
        with _urlreq.urlopen(req, timeout=20) as resp:
            return {"ok": True, "result": json.loads(resp.read().decode("utf-8") or "{}")}
    except Exception as exc:  # noqa: BLE001 - never echo credentials
        return {"ok": False, "error": {"code": "SURFACE_ERROR", "message": type(exc).__name__ + ": " + str(exc)[:200]}}


def _recipe_enceladus_call(batch: Dict[str, Any], call: Dict[str, Any], dry_run: bool) -> Dict[str, Any]:
    """In-process Enceladus executor under the recipe-runner principal. Stage 1 routes the recipe.* family;
    other registry actions answer ACTION_NOT_ROUTABLE until the governed execute path is exposed in-process."""
    svc, action = _recipe_service, str(call.get("action") or "")
    args = dict(call.get("arguments") or {})
    project = str(args.pop("project_id", None) or batch.get("project_id") or "")
    if svc is None or not action.startswith("recipe."):
        return {"ok": False, "error": {"code": "ACTION_NOT_ROUTABLE", "message": f"{action or '?'} is not routable in-process by the recipe runner yet."}}
    ctx, actor = _recipe_context(), SOURCE_PRINCIPAL_RECIPE
    fns = {"recipe.create": svc.create, "recipe.validate": svc.validate,
           "recipe.publish_request": svc.publish_request, "recipe.deprecate": svc.deprecate}
    if action == "recipe.get":
        code, out = svc.get(ctx, project, str(args.get("recipe_id") or ""), args.get("version"))
    elif action == "recipe.list":
        code, out = svc.list_recipes(ctx, project, args)
    elif action in fns:
        code, out = fns[action](ctx, project, args, actor, dry_run)
    else:
        return {"ok": False, "error": {"code": "ACTION_NOT_ROUTABLE", "message": f"{action} is not routable in-process."}}
    if code >= 300:
        return {"ok": False, "error": {"code": str(out.get("error_code") or "STEP_ERROR"), "message": str(out.get("error") or "step failed")[:300]}}
    return {"ok": True, "result": out, "receipt": _recipe_run_service.receipt_of(out)}


SOURCE_PRINCIPAL_RECIPE = "recipe-runner"


def _recipe_run_execute(batch: Dict[str, Any]) -> Dict[str, Any]:
    """ONE execute call per segment: dispatch each call by surface."""
    def call_one(call: Dict[str, Any], dry_run: bool) -> Dict[str, Any]:
        surface = str(call.get("surface") or "enceladus")
        if surface == "enceladus":
            return _recipe_enceladus_call(batch, call, dry_run)
        return _recipe_surface_post(surface, call, dry_run)
    exe = _recipe_mcp_executor()
    if exe is None:   # RECIPE_MCP_API_KEY_SECRET_ARN unset: recipe.* in-process, other enceladus steps ACTION_NOT_ROUTABLE
        return _recipe_run_service.run_batch_locally(batch, call_one)
    return _recipe_mcp_executor_module.execute_batch(batch, exe, _recipe_runner_session(batch), call_one)


try:
    import recipe_mcp_executor as _recipe_mcp_executor_module
except Exception:  # noqa: BLE001 - packaging gap: the in-process path keeps working
    _recipe_mcp_executor_module = None
_RECIPE_MCP: Dict[str, Any] = {"executor": None}


def _recipe_mcp_executor():
    """DVP-TSK-968 E4-R16: the governed-MCP executor when RECIPE_MCP_API_KEY_SECRET_ARN is configured, else None."""
    if _recipe_mcp_executor_module is None or not os.environ.get("RECIPE_MCP_API_KEY_SECRET_ARN", "").strip():
        return None
    if _RECIPE_MCP["executor"] is None:
        _RECIPE_MCP["executor"] = _recipe_mcp_executor_module.EnceladusMcpExecutor.from_env()
    return _RECIPE_MCP["executor"]


def _recipe_runner_session(batch: Dict[str, Any]):
    """The run's agent session (stored on the run item by the claim write that precedes every segment)."""
    try:
        item = _recipe_context().get(str(batch.get("project_id") or ""), _recipe_run_service.run_key(str(batch.get("run_id") or "")))
    except Exception:  # noqa: BLE001
        item = None
    if isinstance(item, dict) and item.get("runner_session_id"):
        return {"session_id": item["runner_session_id"], "sci": item.get("runner_sci")}
    return None


def _recipe_mcp_ctx_kwargs() -> Dict[str, Any]:
    exe = _recipe_mcp_executor()
    if exe is None:
        return {"governance_hash": (lambda: None)}
    return {"governance_hash": exe.governance_hash, "server_hash": True,
            "session_start": lambda project, run: exe.register_session(project, str(run.get("run_id") or ""), run.get("governance_hash_last")),
            "session_heartbeat": lambda project, run: exe.heartbeat(project, run.get("runner_session_id")),
            "session_end": lambda project, run: exe.retire(
                project, run.get("runner_session_id"), run.get("runner_sci"))}


def _recipe_run_scheduled_sweep(event: Dict[str, Any]) -> Dict[str, Any]:
    """EventBridge rate(15 minutes): POST /recipe-run/sweep equivalent per project (expiry + runner heartbeats)."""
    svc = _recipe_run_service
    if svc is None:
        return {"statusCode": 503, "swept": []}
    projects = [p.strip() for p in str(os.environ.get("RECIPE_SWEEP_PROJECT_IDS") or "enceladus,devops").split(",") if p.strip()]
    swept = []
    for project in projects:
        try:
            code, _body = svc.sweep(_recipe_run_context(), project, {}, "recipe-sweeper")
            swept.append({"project_id": project, "status": code})
        except Exception as exc:  # noqa: BLE001
            swept.append({"project_id": project, "error": type(exc).__name__})
    return {"statusCode": 200, "swept": swept}


def _recipe_run_context():
    base = _recipe_context()

    def mint(project):
        prefix = _get_project_prefix(project)
        if not prefix:
            raise RuntimeError(f"Project '{project}' has no prefix.")
        return _next_record_id(project, prefix, "recipe_run")

    # The Lambda cannot compute the governance hash: the caller's hash (MCP injects its current one on
    # every resume) is compared with governance_hash_last, so drift is detected per segment.
    return _recipe_run_service.RunContext(
        get=base.get, put=base.put, query=base.query, mint=mint, now=base.now, escalate=base.escalate,
        escalation=base.escalation, execute=_recipe_run_execute, **_recipe_mcp_ctx_kwargs(),
        surface_ready=_recipe_surface_ready, withdraw=lambda project, esc_id, reason: False)


def _handle_recipe_run_route(method: str, project_id: str, run_id: Optional[str], sub: Optional[str],
                             body: Dict[str, Any], query: Dict[str, Any]) -> Dict:
    """Routes: POST /recipe-run (start; mode dry_run|to_next_gate), GET /recipe-run/list, GET /recipe-run/{RUN},
    POST /recipe-run/{RUN}/resume|cancel, POST /recipe-run/{RUN}/apply (hub recipe_run_step applier),
    POST /recipe-run/sweep (runner sweeper)."""
    svc = _recipe_run_service
    if svc is None:
        return _error(503, "Recipe run service is not packaged with this deployment.")
    body = body if isinstance(body, dict) else {}
    actor = str((body.get("write_source") or {}).get("provider") or "unknown")
    dry_run = body.get("dry_run") is True or str(body.get("dry_run") or "").lower() == "true"
    ctx = _recipe_run_context()
    if method == "GET":
        res = svc.list_runs(ctx, project_id, query or {}) if run_id in (None, "list") else svc.get(ctx, project_id, run_id)
    elif method == "POST":
        if run_id in (None, "create") and not sub:
            res = svc.start(ctx, project_id, body, actor, dry_run)
        elif run_id == "sweep" and not sub:
            res = svc.sweep(ctx, project_id, body, actor)
        elif sub == "resume":
            res = svc.resume(ctx, project_id, run_id or "", body, actor, dry_run)
        elif sub == "cancel":
            res = svc.cancel(ctx, project_id, run_id or "", body, actor, dry_run)
        elif sub == "apply":
            res = svc.apply_gate(ctx, project_id, run_id or "", body, actor)
            res = (res[0], {"success": True, "status": "applied", "result": res[1]} if res[0] < 300
                   else dict(res[1], status="failed"))
        else:
            return _error(405, f"Unknown recipe-run action '{sub or run_id}'.")
    else:
        return _error(405, f"Method {method} not allowed on /recipe-run.")
    return _response(res[0], res[1])


def _handle_recipe_route(method: str, project_id: str, rec_id: Optional[str], sub: Optional[str],
                         body: Dict[str, Any], query: Dict[str, Any]) -> Dict:
    """Routes: GET /recipe/list, GET /recipe/{REC}[?version=], POST /recipe (create), POST /recipe/{REC}
    (new version), POST /recipe/{REC}/validate|publish-request|deprecate, POST /recipe/{REC}/apply (hub hook)."""
    svc = _recipe_service
    if svc is None:
        return _error(503, "Recipe service is not packaged with this deployment.")
    body = body if isinstance(body, dict) else {}
    actor = str((body.get("write_source") or {}).get("provider") or "unknown")
    dry_run = body.get("dry_run") is True or str(body.get("dry_run") or "").lower() == "true"
    if rec_id and rec_id not in ("list", "create"):
        body["recipe_id"] = rec_id
    ctx = _recipe_context()
    if method == "GET":
        if rec_id in (None, "list"):
            res = svc.list_recipes(ctx, project_id, query or {})
        else:
            res = svc.get(ctx, project_id, rec_id, (query or {}).get("version"))
    elif method == "POST":
        if sub == "apply":
            res = svc.apply_decision(ctx, project_id, rec_id or "", body, actor)
            res = (res[0], {"success": True, "status": "applied", "result": res[1]} if res[0] < 300
                   else dict(res[1], status="failed"))
        elif sub == "validate":
            res = svc.validate(ctx, project_id, body, actor, dry_run)
        elif sub == "publish-request":
            res = svc.publish_request(ctx, project_id, body, actor, dry_run)
        elif sub == "deprecate":
            res = svc.deprecate(ctx, project_id, body, actor, dry_run)
        elif rec_id in (None, "create") or not sub:
            res = svc.create(ctx, project_id, body, actor, dry_run)
        else:
            return _error(405, f"Unknown recipe action '{sub}'.")
    else:
        return _error(405, f"Method {method} not allowed on /recipe.")
    return _response(res[0], res[1])


def _lambda_handler_inner(event: Dict, context: Any) -> Dict:
    if isinstance(event, dict) and event.get("recipe_run_sweep") and "requestContext" not in event:
        return _recipe_run_scheduled_sweep(event)
    if _is_escalation_scheduled_sweep(event):
        return _escalation_scheduled_sweep(event)
    method = (
        (event.get("requestContext") or {}).get("http", {}).get("method")
        or event.get("httpMethod", "")
    )
    path = event.get("rawPath") or event.get("path", "")
    query_params = event.get("queryStringParameters") or {}

    # CORS preflight
    if method == "OPTIONS":
        preflight = {"statusCode": 204, "headers": _cors_headers(), "body": ""}
        if _RE_ESCALATION.match(path):
            preflight = _hub_cors_override(event, preflight)
        return preflight

    # --- ENC-TSK-V49: the reserved train name, on every route that writes. The two writes that may carry it (a task's status
    # and worklog) are judged again in their handlers. ---
    _raw = str(event.get("body") or "")
    if method not in ("GET", "HEAD") and (train_actor.ACTOR in _raw.lower() or "\\" in _raw):  # a backslash: JSON can spell it in escapes
        try:
            _named = json.loads(_raw or "{}")
        except (ValueError, TypeError):
            _named = {}
        _m_task, _m_sub = _RE_RECORD.match(path), _RE_RECORD_SUB.match(path)
        _train_refused = _train_actor_name_refusal(_named if isinstance(_named, dict) else {}, event, path.rsplit("/", 1)[-1], allowed=bool(
            (method == "PATCH" and _m_task and _m_task.group("type") == "task")
            or (method == "POST" and _m_sub and _m_sub.group("type") == "task" and _m_sub.group("sub") == "log")))
        if _train_refused:
            return _train_refused

    # --- Route: GET /pending-updates ---
    if method == "GET" and _RE_PENDING_UPDATES.match(path):
        claims, auth_err = _authenticate(event, ["tracker:read"])
        if auth_err:
            return auth_err
        return _handle_pending_updates(query_params)

    # --- Route: dedup tier-review surface (ENC-TSK-I08) ---
    m_dedup = _RE_DEDUP_REVIEW.match(path)
    if m_dedup:
        project_id = m_dedup.group("project")
        if method != "POST":
            return _error(405, "Method not allowed on /dedup-review. Use POST with op=propose|approve.")
        try:
            body = json.loads(event.get("body") or "{}")
        except (ValueError, TypeError):
            return _error(400, "Invalid JSON body.")
        op = str(body.get("op", "")).strip().lower()
        # propose is mutation-free (read scope); approve and auto-merge write (write
        # scope). approve is additionally io-Cognito-gated inside _handle_dedup_approve;
        # auto-merge (ENC-TSK-I09) is MECHANICAL — gated by flag + kill switch + per-pair
        # certificate, not by an io session.
        scopes = ["tracker:write"] if op in ("approve", "auto-merge") else ["tracker:read"]
        claims, auth_err = _authenticate(event, scopes)
        if auth_err:
            return auth_err
        project_err = _validate_project_exists(project_id)
        if project_err:
            return _error(404, project_err)
        _normalize_write_source(body, claims)
        if op == "propose":
            return _handle_dedup_propose(project_id, body)
        elif op == "approve":
            return _handle_dedup_approve(project_id, body, claims)
        elif op == "auto-merge":
            return _handle_dedup_auto_merge(project_id, body, claims)
        else:
            return _error(400, "Field 'op' must be 'propose', 'approve', or 'auto-merge'.")

    # --- Route: escalations (ENC-FTR-121 Ph1+Ph2 / ENC-TSK-J68, ENC-TSK-J69) ---
    m_escalation = _RE_ESCALATION.match(path)
    if m_escalation:
        project_id = m_escalation.group("project")
        escalation_id = m_escalation.group("id")
        escalation_sub = m_escalation.group("sub")
        hub_token = _hub_token_from_event(event)
        if hub_token is not None:
            # DVP-TSK-A17 part 2: HubExchange is accepted ONLY on POST /{project}/escalation.
            if not (method == "POST" and not escalation_id and not escalation_sub):
                return _hub_cors_override(event, _error(403, "The hub exchange principal is not accepted on this route."))
            claims, auth_err = _authenticate_hub_exchange(hub_token)
            if auth_err:
                return _hub_cors_override(event, auth_err)
        else:
            claims, auth_err = _authenticate(
                event,
                ["tracker:read"] if method == "GET" else ["tracker:write"],
            )
        if auth_err:
            return auth_err
        # ENC-ISS-773: '*' / '_' = all projects, valid only for the list read
        # and the expiry sweep.
        cross_scope = project_id in ("*", "_")
        if cross_scope and not (
            (method == "GET" and escalation_id in (None, "list"))
            or (method == "POST" and escalation_id == "sweep")
        ):
            return _error(400, (
                "Project '*' / '_' (all projects) is valid only for "
                "GET /escalation[/list] and POST /escalation/sweep."
            ))
        project_err = None if cross_scope else _validate_project_exists(project_id)
        if project_err:
            return _error(404, project_err)
        if method == "POST" and escalation_sub == "apply":
            try:
                body = json.loads(event.get("body") or "{}")
            except (ValueError, TypeError):
                return _error(400, "Invalid JSON body.")
            _normalize_write_source(body, claims)
            return _handle_escalation_apply(project_id, escalation_id, body)
        elif method == "POST" and escalation_id == "sweep":
            try:
                body = json.loads(event.get("body") or "{}")
            except (ValueError, TypeError):
                body = {}
            return _handle_escalation_sweep(project_id, body if isinstance(body, dict) else {})
        elif method == "POST" and not escalation_id:
            try:
                body = json.loads(event.get("body") or "{}")
            except (ValueError, TypeError):
                return _error(400, "Invalid JSON body.")
            _normalize_write_source(body, claims)
            if hub_token is not None:
                return _hub_cors_override(event, _handle_escalation_request(project_id, body, hub=claims))
            return _handle_escalation_request(project_id, body)
        elif method == "GET" and escalation_id == "list":
            # Pseudo-id alias: gamma APIGW registers {recordType}/{recordId}
            # but not the bare {recordType} collection path, so the list
            # surface rides GET /{project}/escalation/list (ENC-TSK-J69;
            # found during ENC-TSK-J68 gamma validation). "list" can never
            # collide with a server-minted ENC-ESC-* id.
            return _handle_escalation_list(project_id, query_params)
        elif method == "GET" and escalation_id:
            return _handle_escalation_get(project_id, escalation_id)
        elif method == "GET":
            return _handle_escalation_list(project_id, query_params)
        return _error(405, f"Method {method} not allowed on /escalation.")

    # --- Route: recipes (DVP-TSK-968 part A / DVP-FTR-106) ---
    m_recipe = _RE_RECIPE.match(path)
    if m_recipe:
        project_id = m_recipe.group("project")
        claims, auth_err = _authenticate(event, ["tracker:read"] if method == "GET" else ["tracker:write"])
        if auth_err:
            return auth_err
        project_err = _validate_project_exists(project_id)
        if project_err:
            return _error(404, project_err)
        recipe_body: Dict[str, Any] = {}
        if method == "POST":
            try:
                recipe_body = json.loads(event.get("body") or "{}")
            except (ValueError, TypeError):
                return _error(400, "Invalid JSON body.")
            if not isinstance(recipe_body, dict):
                return _error(400, "Body must be a JSON object.")
            _normalize_write_source(recipe_body, claims)
        return _handle_recipe_route(method, project_id, m_recipe.group("id"), m_recipe.group("sub"),
                                    recipe_body, query_params)

    # --- Route: recipe runs (DVP-TSK-968 part B / DVP-FTR-106) ---
    m_run = _RE_RECIPE_RUN.match(path)
    if m_run:
        project_id = m_run.group("project")
        claims, auth_err = _authenticate(event, ["tracker:read"] if method == "GET" else ["tracker:write"])
        if auth_err:
            return auth_err
        project_err = _validate_project_exists(project_id)
        if project_err:
            return _error(404, project_err)
        run_body: Dict[str, Any] = {}
        if method == "POST":
            try:
                run_body = json.loads(event.get("body") or "{}")
            except (ValueError, TypeError):
                return _error(400, "Invalid JSON body.")
            if not isinstance(run_body, dict):
                return _error(400, "Body must be a JSON object.")
            _normalize_write_source(run_body, claims)
        return _handle_recipe_run_route(method, project_id, m_run.group("id"), m_run.group("sub"),
                                        run_body, query_params)

    # --- Route: typed relationship edges (ENC-FTR-049) ---
    m_rel = _RE_RELATIONSHIP.match(path)
    if m_rel:
        project_id = m_rel.group("project")
        claims, auth_err = _authenticate(
            event,
            ["tracker:read"] if method == "GET" else ["tracker:write"],
        )
        if auth_err:
            return auth_err
        project_err = _validate_project_exists(project_id)
        if project_err:
            return _error(404, project_err)
        try:
            body = json.loads(event.get("body") or "{}")
        except (ValueError, TypeError):
            body = {}
        _normalize_write_source(body, claims)
        if method == "POST":
            return _handle_create_relationship(project_id, body)
        elif method == "DELETE":
            return _handle_archive_relationship(project_id, query_params)
        elif method == "GET":
            return _handle_list_relationships(project_id, query_params)
        else:
            return _error(405, f"Method {method} not allowed on /relationship.")

    # --- Route: sub-resource operations (log, checkout, acceptance-evidence) ---
    m_sub = _RE_RECORD_SUB.match(path)
    if m_sub:
        project_id = m_sub.group("project")
        record_type = m_sub.group("type")
        record_id = m_sub.group("id")
        sub = m_sub.group("sub")

        # ENC-TSK-S96-0D: the lifecycle backfill additionally needs tracker:backfill
        # when an internal-key scope map is configured.
        _sub_scopes = ["tracker:read"] if method == "GET" else ["tracker:write"]
        if sub == "lifecycle-backfill":
            _sub_scopes = ["tracker:write", "tracker:backfill"]
        claims, auth_err = _authenticate(event, _sub_scopes)
        if auth_err:
            return auth_err

        project_err = _validate_project_exists(project_id)
        if project_err:
            return _error(404, project_err)

        try:
            body = json.loads(event.get("body") or "{}")
        except (ValueError, TypeError):
            body = {}
        _normalize_write_source(body, claims)

        if sub == "log" and method == "POST":
            return _handle_log(project_id, record_type, record_id, body, event=event)
        elif sub == "extend" and method == "POST" and record_type == "lesson":
            return _handle_lesson_extend(project_id, record_id, body)
        elif sub == "checkout" and method == "POST":
            return _handle_checkout(project_id, record_type, record_id, body, event=event, claims=claims)
        elif sub == "checkout" and method == "DELETE":
            return _handle_release(project_id, record_type, record_id, body, event=event, claims=claims)
        elif sub == "acceptance-evidence" and method == "POST":
            return _handle_acceptance_evidence(project_id, record_type, record_id, body)
        elif sub == "lifecycle-backfill" and method == "POST":
            return _handle_lifecycle_backfill(project_id, record_type, record_id, body, claims)
        else:
            return _error(405, f"Method {method} not allowed on /{sub}.")

    # --- Route: single record (GET, PATCH) ---
    m_record = _RE_RECORD.match(path)
    if m_record:
        project_id = m_record.group("project")
        record_type = m_record.group("type")
        record_id = m_record.group("id")

        claims, auth_err = _authenticate(
            event,
            ["tracker:read"] if method == "GET" else ["tracker:write"],
        )
        if auth_err:
            return auth_err

        # ENC-TSK-Q10 / ENC-ISS-791: sentinel project -> resolve from the record id.
        # GET only; writes never get the sentinel (they hit project validation below).
        if project_id == PROJECT_SENTINEL and method == "GET":
            resolved_project = _resolve_project_for_record_id(record_id)
            if not resolved_project:
                prefix_match = _RECORD_ID_PREFIX_RE.match(record_id)
                return _error(
                    404,
                    f"Record not found: {record_id}",
                    unknown_prefix=prefix_match.group(1).upper() if prefix_match else "",
                )
            return _handle_get_record(resolved_project, record_type, record_id)

        project_err = _validate_project_exists(project_id)
        if project_err:
            return _error(404, project_err)

        if method == "GET":
            return _handle_get_record(project_id, record_type, record_id)
        elif method == "PATCH":
            try:
                body = json.loads(event.get("body") or "{}")
            except (ValueError, TypeError):
                return _error(400, "Invalid JSON body.")
            _normalize_write_source(body, claims)
            return _handle_update_field(project_id, record_type, record_id, body, event=event, claims=claims)
        else:
            return _error(405, f"Method {method} not allowed. Use GET or PATCH.")

    # --- Route: type collection (POST = create) ---
    m_type = _RE_TYPE_COLLECTION.match(path)
    if m_type:
        project_id = m_type.group("project")
        record_type = m_type.group("type")

        claims, auth_err = _authenticate(event, ["tracker:write"])
        if auth_err:
            return auth_err

        project_err = _validate_project_exists(project_id)
        if project_err:
            return _error(404, project_err)

        if method == "POST":
            try:
                body = json.loads(event.get("body") or "{}")
            except (ValueError, TypeError):
                return _error(400, "Invalid JSON body.")
            _normalize_write_source(body, claims)
            return _handle_create_record(project_id, record_type, body, event=event)
        else:
            return _error(405, f"Method {method} not allowed. Use POST to create.")

    # --- Route: project listing (GET) ---
    m_project = _RE_PROJECT.match(path)
    if m_project:
        project_id = m_project.group("project")

        # Don't require auth for listing? Actually yes, require it.
        claims, auth_err = _authenticate(event, ["tracker:read"])
        if auth_err:
            return auth_err

        if method == "GET":
            return _handle_list_records(project_id, query_params)
        else:
            return _error(405, f"Method {method} not allowed. Use GET to list.")

    return _error(404, f"No route matched: {method} {path}")


def _wa_tool_for(method: str, path: str) -> Tuple[str, str, str]:
    """(tool, project_id, record_id) for a mutating tracker request (ENC-TSK-S26-0A)."""
    m = _RE_RECORD_SUB.match(path)
    if m:
        sub = m.group("sub")
        tool = {
            ("log", "POST"): "tracker.log", ("checkout", "POST"): "checkout.task",
            ("checkout", "DELETE"): "checkout.release",
            ("acceptance-evidence", "POST"): "tracker.set_acceptance_evidence",
            ("lifecycle-backfill", "POST"): "tracker.lifecycle_backfill",
        }.get((sub, method), f"tracker.{sub}")
        return tool, m.group("project"), m.group("id")
    m = _RE_RECORD.match(path)
    if m:
        return "tracker.set", m.group("project"), m.group("id")
    m = _RE_TYPE_COLLECTION.match(path)
    if m:
        return "tracker.create", m.group("project"), ""
    for tool, rx in (("tracker.escalation", _RE_ESCALATION), ("tracker.dedup_review", _RE_DEDUP_REVIEW),
                     ("tracker.recipe", _RE_RECIPE), ("tracker.recipe_run", _RE_RECIPE_RUN),
                     ("tracker.relationship", _RE_RELATIONSHIP)):
        m = rx.match(path)
        if m:
            return tool, m.group("project"), (m.groupdict().get("id") or "")
    return f"tracker.{method.lower()}", "", ""


# ---------------------------------------------------------------------------
# ENC-TSK-S28-0F (BRD DOC-E32D0ED08473 ruling D3): tool-side governance_hash verification.
# The MCP server may invoke this Lambda directly (qualified `live` alias); a direct invoke is NEVER treated as
# pre-validated. When a request body carries governance_hash it is compared with the current hash from the same
# governance source the MCP server uses (governance API GET /hash), cached at module level for 60 s. A mismatch
# is a 409 GOVERNANCE_STALE envelope. A request that never sent a hash keeps today's behaviour (no check) and is
# logged `governance_hash_verified: false`. Duplicated per Lambda (stdlib only, no shared layer change).
# ---------------------------------------------------------------------------
_GOV_HASH_TTL_SECONDS = 60.0
_GOV_HASH_FORCE_MIN_AGE_SECONDS = 5.0  # a mismatch re-fetches once, but not more often than this
_GOV_HASH_FAIL_BACKOFF_SECONDS = 30.0  # after an unreachable governance API, do not stall every write on a 5 s timeout
_GOV_HASH_CACHE: Dict[str, Any] = {"value": "", "at": 0.0, "fail_at": 0.0}


def _gov_hash_is_gamma() -> bool:
    suffix = (os.environ.get("ENVIRONMENT_SUFFIX") or os.environ.get("ENV_SUFFIX") or "").strip().lower()
    if suffix:
        return suffix.lstrip("-") == "gamma"
    return os.environ.get("AWS_LAMBDA_FUNCTION_NAME", "").strip().lower().endswith("-gamma")


def _governance_hash_url() -> str:
    base = (
        os.environ.get("ENCELADUS_GOVERNANCE_API_BASE")
        or os.environ.get("GOVERNANCE_API_BASE")
        or (
            "https://enceladus-gamma.jreese.net/api/v1/governance"
            if _gov_hash_is_gamma()
            else "https://enceladus.jreese.net/api/v1/governance"
        )
    )
    return base.rstrip("/") + "/hash"


def _gov_hash_keys() -> List[str]:
    keys: List[str] = []
    for raw in (
        os.environ.get("ENCELADUS_GOVERNANCE_API_INTERNAL_API_KEY", ""),
        os.environ.get("COORDINATION_INTERNAL_API_KEY", ""),
        os.environ.get("ENCELADUS_COORDINATION_API_INTERNAL_API_KEY", ""),
        os.environ.get("ENCELADUS_COORDINATION_INTERNAL_API_KEY", ""),
        os.environ.get("COORDINATION_INTERNAL_API_KEY_PREVIOUS", ""),
        os.environ.get("COORDINATION_INTERNAL_API_KEYS", ""),
    ):
        for part in str(raw or "").split(","):
            part = part.strip()
            if part and part not in keys:
                keys.append(part)
    return keys


def _current_governance_hash(force: bool = False) -> str:
    """Current governance hash (module-level 60 s TTL cache); '' when the governance API is unreachable."""
    now = time.time()
    cached = _GOV_HASH_CACHE.get("value") or ""
    age = now - float(_GOV_HASH_CACHE.get("at") or 0.0)
    if cached and age < _GOV_HASH_TTL_SECONDS and not (force and age >= _GOV_HASH_FORCE_MIN_AGE_SECONDS):
        return cached
    if now - float(_GOV_HASH_CACHE.get("fail_at") or 0.0) < _GOV_HASH_FAIL_BACKOFF_SECONDS:
        return cached if (cached and age < 2 * _GOV_HASH_TTL_SECONDS) else ""
    url = _governance_hash_url()
    for key in _gov_hash_keys() or [""]:
        headers = {"Accept": "application/json", "User-Agent": "enceladus-tool-lambda/governance-hash"}
        if key:
            headers["X-Coordination-Internal-Key"] = key
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8") or "{}")
        except Exception:  # noqa: BLE001 - try the next key; unreachable -> '' (caller fails open, flagged)
            continue
        value = str((data or {}).get("governance_hash") or "").strip() if isinstance(data, dict) else ""
        if value:
            _GOV_HASH_CACHE["value"], _GOV_HASH_CACHE["at"], _GOV_HASH_CACHE["fail_at"] = value, now, 0.0
            return value
    _GOV_HASH_CACHE["fail_at"] = now
    return cached if (cached and age < 2 * _GOV_HASH_TTL_SECONDS) else ""


def _wa_set_governance_verified(verified: bool, **extra: Any) -> None:
    if _WA:
        _WA.setdefault("extra", {})["governance_hash_verified"] = bool(verified)
        _WA["extra"].update(extra)


def _verify_governance_hash(body_hash: Any) -> Optional[Dict]:
    """None when the request may proceed, else the 409 GOVERNANCE_STALE response. Sets the audit-line flag."""
    provided = str(body_hash or "").strip()
    if not provided:
        _wa_set_governance_verified(False)  # caller never sent one: today's behaviour
        return None
    current = _current_governance_hash()
    if current and provided != current:
        current = _current_governance_hash(force=True) or current  # self-heal a stale cache once
    if not current:
        _wa_set_governance_verified(False, governance_hash_check="unavailable")  # fail open, but flagged
        return None
    if provided == current:
        _wa_set_governance_verified(True)
        return None
    _wa_set_governance_verified(False, governance_hash_check="mismatch")
    return _error(
        409,
        "GOVERNANCE_STALE: provided governance_hash does not match the current governance bundle",
        code="GOVERNANCE_STALE",
        retryable=True,
        provided=provided,
        current=current,
        self_correct="Re-read the current hash (connection_health / governance_hash) and resubmit with it.",
    )


def _body_governance_hash(event: Dict) -> str:
    raw = event.get("body")
    if isinstance(raw, str) and event.get("isBase64Encoded"):
        try:
            raw = base64.b64decode(raw).decode("utf-8")
        except Exception:  # noqa: BLE001
            return ""
    if not isinstance(raw, str) or "governance_hash" not in raw:
        return ""
    try:
        body = json.loads(raw)
    except ValueError:
        return ""
    return str(body.get("governance_hash") or "") if isinstance(body, dict) else ""


def lambda_handler(event: Dict, context: Any) -> Dict:
    """ENC-TSK-S26-0A wrapper: one [WRITE-AUDIT] line per mutating request, correlation_id accepted."""
    method = ""
    if isinstance(event, dict):
        method = str(
            (event.get("requestContext") or {}).get("http", {}).get("method") or event.get("httpMethod", "")
        ).upper()
    if method not in ("POST", "PUT", "PATCH", "DELETE"):
        return _lambda_handler_inner(event, context)
    _wa_begin(event, context, "tracker_mutation")
    path = event.get("rawPath") or event.get("path", "")
    tool, project_id, record_id = _wa_tool_for(method, path)
    _WA["write_tool"] = tool  # stamped on the item beside correlation_id
    status = 500
    resp: Any = None
    try:
        # ENC-TSK-S28-0F: never treat a direct invoke as pre-validated.
        resp = _verify_governance_hash(_body_governance_hash(event)) or _lambda_handler_inner(event, context)
        status = int((resp or {}).get("statusCode", 200))
        return _wa_inject_ack(resp)
    finally:
        _wa_emit(tool, project_id, record_id or (_wa_find_id(resp) if resp else ""), status)


# ENC-TSK-S28-0A (BRD DOC-E32D0ED08473 W1.1): construct the write-path boto3 clients at module import so a cold
# start pays the client/service-model load during init (inside the SnapStart snapshot when enabled) instead of on the
# first request. The lazy getters stay the single accessors (same singletons, same config); each warm-up is
# failure-isolated and Lambda-only, so unit tests and local runs see no behavior change.
def _warm_clients() -> None:
    if not os.environ.get("AWS_LAMBDA_FUNCTION_NAME"):
        return
    if os.environ.get("AWS_LAMBDA_INITIALIZATION_TYPE") == "snap-start":
        # A client built during the SnapStart init phase would freeze the snapshot-time credentials; leave the lazy
        # memoized getters to build it after restore so it resolves fresh ones.
        logger.info("[INFO] boto3 client warm-up skipped (SnapStart init: lazy post-restore build)")
        return
    logger.info("[INFO] boto3 client warm-up: eager init-time build")
    for getter in (_get_ddb, _get_events, _get_sns, _get_lambda_client):
        try:
            getter()
        except Exception:  # noqa: BLE001 - warm-up is best-effort; the lazy getter retries on first use
            pass


_warm_clients()


_WA_INIT_MS = int((time.perf_counter() - _WA_T0) * 1000)
