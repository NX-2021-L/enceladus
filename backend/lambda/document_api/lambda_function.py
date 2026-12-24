"""document_api/lambda_function.py

Lambda API for agent document management on Enceladus.
Handles PUT (upload), GET (retrieve), PATCH (edit), and search operations
for .md documents stored on S3 with metadata in DynamoDB.

Routes (via API Gateway proxy):
    PUT    /api/v1/documents                         — upload new document
    GET    /api/v1/documents/{documentId}             — retrieve document + content
    GET    /api/v1/documents/{documentId}?digest_only=true — digest projection, no content (ENC-TSK-P69)
    GET    /api/v1/documents/{documentId}/manifest     — digest projection, no content (ENC-TSK-P69)
    GET    /api/v1/documents?project={id}             — list documents by project
    PATCH  /api/v1/documents/{documentId}             — edit document
    GET    /api/v1/documents/search?<params>          — search documents
    OPTIONS /api/v1/documents[/*]                     — CORS preflight

Auth:
    Reads `enceladus_id_token` cookie from Cookie header.
    Validates JWT using Cognito JWKS (RS256, cached module-level).
    Optional service-to-service auth via X-Coordination-Internal-Key when
    DOCUMENT_API_INTERNAL_API_KEY (or COORDINATION_INTERNAL_API_KEY) is set.

Environment variables:
    COGNITO_USER_POOL_ID   us-east-1_b2D0V3E1k
    COGNITO_CLIENT_ID      6q607dk3liirhtecgps7hifmlk
    DOCUMENTS_TABLE        default: documents
    PROJECTS_TABLE         default: projects
    S3_BUCKET              default: jreese-net
    S3_PREFIX              default: agent-documents
    DYNAMODB_REGION        default: us-west-2
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import logging
import os
import re
import sys
import time

_WA_T0 = time.perf_counter()  # ENC-TSK-S26-0A: init_ms origin
import uuid
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote
import urllib.request

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

try:  # ENC-TSK-U19: vendored to the function root by .build_extras
    import cookie_write_guard
except ImportError:  # repo checkout: the one source lives beside coordination_api
    sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "coordination_api"))
    import cookie_write_guard

# ENC-TSK-P69: pure-function outline parser, shared by the digest/manifest
# read path (this file) and, later, ELR (via .build_extras). No boto3
# imports in outline.py — keep it that way.
import outline as outline_mod

# ENC-TSK-P71: pure section-patch engine (anchor resolution, section ops,
# heading rebasing, block-id stamping) for POST .../sections. Same
# no-boto3-imports contract as outline.py, for the same ELR-vendoring reason.
import sections as sections_mod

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

DOCUMENTS_TABLE = os.environ.get("DOCUMENTS_TABLE", "documents")
PROJECTS_TABLE = os.environ.get("PROJECTS_TABLE", "projects")
TRACKER_TABLE = os.environ.get("TRACKER_TABLE", "devops-project-tracker")
DYNAMODB_REGION = os.environ.get("DYNAMODB_REGION", "us-west-2")
S3_BUCKET = os.environ.get("S3_BUCKET", "jreese-net")
S3_PREFIX = os.environ.get("S3_PREFIX", "agent-documents")
S3_REFERENCE_PREFIX = os.environ.get("S3_REFERENCE_PREFIX", "mobile/v1/reference")
S3_GOVERNANCE_PREFIX = os.environ.get("S3_GOVERNANCE_PREFIX", "governance/live")
COGNITO_USER_POOL_ID = os.environ.get("COGNITO_USER_POOL_ID", "")
COGNITO_CLIENT_ID = os.environ.get("COGNITO_CLIENT_ID", "")
DOCUMENT_API_INTERNAL_API_KEY = os.environ.get(
    "DOCUMENT_API_INTERNAL_API_KEY",
    os.environ.get(
        "COORDINATION_INTERNAL_API_KEY",
        os.environ.get(
            "ENCELADUS_COORDINATION_API_INTERNAL_API_KEY",
            os.environ.get("ENCELADUS_COORDINATION_INTERNAL_API_KEY", ""),
        ),
    ),
)
DOCUMENT_API_INTERNAL_API_KEY_PREVIOUS = os.environ.get(
    "DOCUMENT_API_INTERNAL_API_KEY_PREVIOUS",
    os.environ.get(
        "COORDINATION_INTERNAL_API_KEY_PREVIOUS",
        os.environ.get("ENCELADUS_COORDINATION_INTERNAL_API_KEY_PREVIOUS", ""),
    ),
)
DOCUMENT_API_INTERNAL_API_KEYS = _normalize_api_keys(
    os.environ.get("DOCUMENT_API_INTERNAL_API_KEYS", ""),
    os.environ.get("ENCELADUS_COORDINATION_API_INTERNAL_API_KEYS", ""),
    os.environ.get("ENCELADUS_COORDINATION_INTERNAL_API_KEYS", ""),
    os.environ.get("COORDINATION_INTERNAL_API_KEYS", ""),
    DOCUMENT_API_INTERNAL_API_KEY,
    DOCUMENT_API_INTERNAL_API_KEY_PREVIOUS,
)
_INTERNAL_SCOPE_MAP_RAW = (
    os.environ.get("COORDINATION_INTERNAL_API_KEY_SCOPES", "")
    or os.environ.get("ENCELADUS_INTERNAL_API_KEY_SCOPES", "")
).strip()
GOVERNANCE_PROJECT_ID = os.environ.get("GOVERNANCE_PROJECT_ID", "devops")
GOVERNANCE_KEYWORD = os.environ.get("GOVERNANCE_KEYWORD", "governance-file").strip().lower()
PROJECT_REFERENCE_KEYWORD = os.environ.get("PROJECT_REFERENCE_KEYWORD", "project-reference").strip().lower()
SYNC_CREATED_BY = "document-api-sync"
CORS_ORIGIN = "https://enceladus.jreese.net"
MAX_CONTENT_SIZE = 1_048_576  # 1 MB max document content
MAX_TITLE_LENGTH = 500
MAX_DESCRIPTION_LENGTH = 5000
MAX_KEYWORDS = 50
MAX_RELATED_ITEMS = 100
PAGE_SIZE = 50
MAX_COMPLIANCE_WARNINGS = 25
MIN_COMPLIANCE_SCORE = int(os.environ.get("MIN_COMPLIANCE_SCORE", "0"))
ALLOWED_FILE_EXTENSIONS = {".md", ".markdown"}

# ---------------------------------------------------------------------------
# Handoff document schema (ENC-FTR-061 / ENC-TSK-B52)
# ---------------------------------------------------------------------------

DOCUMENT_SUBTYPES = {"doc", "handoff", "coe", "wave", "idea", "context-node", "skill", "brd"}
DOCUMENT_SUBTYPES_LEGACY_READ_ONLY = {"blueprint", "narrative", "session-log", "general"}
HANDOFF_STATUSES = {"pending", "claimed", "completed", "stale"}
HANDOFF_STATUS_TRANSITIONS = {
    "pending": {"claimed", "stale"},
    "claimed": {"completed", "stale"},
    "completed": set(),
    "stale": set(),
}
HANDOFF_REQUIRED_FIELDS = {"source_record_id"}  # required when subtype=handoff

# ENC-TSK-J46 / ENC-FTR-096 Ph2: lesson-candidate documents (drafted by the I84
# memory_consolidation Lambda, written directly via DynamoDB) reuse the
# handoff_status attribute as their curation-state field. "approved" is only
# valid for this subtype -- handoff documents keep their own vocabulary above.
CANDIDATE_STATUSES = {"pending", "approved", "stale"}
CANDIDATE_STATUS_TRANSITIONS = {
    "pending": {"approved", "stale"},
    "approved": set(),
    "stale": set(),
}
# Curation-state transitions that constitute promoting/rejecting a lesson
# candidate must come from an io-Cognito PWA session -- never an agent session.
CANDIDATE_GATED_TRANSITIONS = {"approved", "stale"}

# ---------------------------------------------------------------------------
# COE (correction-of-errors) document schema (ENC-FTR-077)
# ---------------------------------------------------------------------------

COE_STATUSES = {"drafting", "under-review", "accepted", "archived"}
COE_STATUS_TRANSITIONS = {
    "drafting": {"under-review"},
    "under-review": {"accepted", "drafting"},
    "accepted": {"archived"},
    "archived": set(),
}

# ---------------------------------------------------------------------------
# Wave (coordination wave tracking) document schema (ENC-FTR-077)
# ---------------------------------------------------------------------------

WAVE_STATUSES = {"active", "concluded", "archived"}
WAVE_STATUS_TRANSITIONS = {
    "active": {"concluded"},
    "concluded": {"archived"},
    "archived": set(),
}

# ---------------------------------------------------------------------------
# ENC-FTR-078: idea / context-node / skill subtypes + doc subtypepattern
# Derivation: DOC-EDEFF7CD0BD5. Caps derived from DOC-TBD-01 (context-node)
# and DOC-TBD-02 (skill). See governance_data_dictionary.json entries
# document.idea / document.context-node / document.skill / document.doc.
# ---------------------------------------------------------------------------

CAP_CONTEXT_NODE = 2048  # readable-body characters (AC-5)
N_MIN_CONTEXT_NODE = 5  # minimum related_items edges (AC-7)
CAP_SKILL_FULL_DESC = 4096  # skill full_description characters (AC-8)
CAP_SKILL_CLAUDE_DESC = 1024  # skill claude_description characters; matches Claude SKILL.md external spec (AC-9)
N_MIN_SKILL = 2  # minimum related_items edges (AC-14)
AGENTSKILLS_SPEC_VERSION_DEFAULT = "0.1.0"

# Subtypepattern canonical format: lowercase alpha and dashes only.
SUBTYPEPATTERN_REGEX = re.compile(r"^[a-z-]+$")

# ENC-FTR-152: subtypepattern values that graduated into first-class document_subtype
# values through the ENC-FTR-078 AC-18 pathway (pattern -> subtype). Writes that still
# send a graduated pattern on a doc are rejected (subtypepattern_graduated) so there is
# one write path; search keeps a deprecated read alias for one minor version (AC-7).
GRADUATED_SUBTYPEPATTERNS = {"brd": "brd"}

# Doc title colon-prefix rejection (AC-15). Case-insensitive leading alpha-or-dash
# word of length 2-31 followed by a colon. Enforced on TITLE_COLON_PREFIX_SUBTYPES.
DOC_TITLE_COLON_PREFIX_REGEX = re.compile(r"^[A-Za-z][A-Za-z-]{1,30}:")
TITLE_COLON_PREFIX_SUBTYPES = {"doc", "brd"}  # brd: ENC-FTR-152 AC-3 title hygiene

# Metadata block lines to strip from content when measuring context-node readable body.
# Mirrors the convention in other governed docs and matches the canonicalization in
# _measure_context_node_readable_body below.
CONTEXT_NODE_METADATA_KEYS = (
    "**Project**",
    "**Related**",
    "**Created**",
    "**Author**",
)

# Pedagogical error messages (AC-2, AC-15).
_ENUM_REDIRECT_MSG = (
    "If this value represents an emergent pattern, use document_subtype='doc' with "
    "subtypepattern='<your-pattern>' (alpha characters and dashes only)."
)
_DOC_TITLE_COLON_PREFIX_MSG = (
    "Title starts with a '<type>:' prefix. Titles should not encode subtype. "
    "Remove the '<type>:' prefix and place '<type>' (lowercased, alpha and dashes only) "
    "into the 'subtypepattern' field."
)


def _canonicalize_subtypepattern(value: Any) -> Optional[str]:
    """Return the canonical (trim+lowercase) form of a subtypepattern input, or None if invalid type."""
    if not isinstance(value, str):
        return None
    return value.strip().lower()


def _subtypepattern_graduated_error(canonical: str) -> Dict:
    """ENC-FTR-152 AC-4: pedagogical 400 for a subtypepattern that is now a document_subtype."""
    target = GRADUATED_SUBTYPEPATTERNS[canonical]
    return _error(
        400,
        (
            f"subtypepattern '{canonical}' has graduated to document_subtype='{target}' "
            f"(ENC-FTR-152). Send document_subtype='{target}' and omit subtypepattern."
        ),
        code="subtypepattern_graduated",
        invalid_value=canonical,
        graduated_to=target,
        dictionary_entity=f"document.{target}",
        remediation=f"Set document_subtype='{target}' and remove subtypepattern from the request.",
    )


def _title_colon_prefix_error(title: str, document_subtype: str, *, in_patch: bool) -> Optional[Dict]:
    """ENC-FTR-078 AC-15 title hygiene (doc and brd); None when the title passes.

    A prefix naming a graduated pattern (e.g. 'BRD:') redirects to document_subtype
    rather than to subtypepattern (ENC-FTR-152 AC-3).
    """
    if document_subtype not in TITLE_COLON_PREFIX_SUBTYPES:
        return None
    match = DOC_TITLE_COLON_PREFIX_REGEX.match(title)
    if not match:
        return None
    prefix = match.group(0)[:-1].lower()
    graduated_to = GRADUATED_SUBTYPEPATTERNS.get(prefix)
    if graduated_to:
        message = (
            f"Title starts with a '{prefix}:' prefix. Titles should not encode subtype, and "
            f"'{prefix}' is a document_subtype (ENC-FTR-152). Remove the prefix and set "
            f"document_subtype='{graduated_to}'."
        )
        remediation = f"Remove the '{prefix}:' prefix from title and set document_subtype='{graduated_to}'."
    elif document_subtype == "doc":
        message = _DOC_TITLE_COLON_PREFIX_MSG
        remediation = (
            "Remove the prefix from title and populate subtypepattern with the lowercased prefix word"
            + (" in the same PATCH." if in_patch else ".")
        )
    else:
        message = "Title starts with a '<type>:' prefix. Titles should not encode subtype; remove the prefix."
        remediation = "Remove the prefix from title."
    return _error(
        400,
        message + f" Title received: {title!r}",
        code="doc_title_colon_prefix_disallowed",
        title=title,
        rejected_regex=r"^[A-Za-z][A-Za-z-]{1,30}:",
        remediation=remediation,
        dictionary_entity=f"document.{document_subtype}",
    )


def _measure_context_node_readable_body(content: str) -> int:
    """
    Compute the readable-body character count for a context-node document.

    Readable body = markdown content with the following stripped:
      (a) the H1 ID line (first line starting with '# ')
      (b) the standard metadata block (lines starting with **Project**/**Related**/
          **Created**/**Author**)
      (c) inline related_items-equivalent edge blocks if present

    The dictionary definition lives at document.context-node.fields.cap_readable_body.
    """
    if not isinstance(content, str):
        return 0
    readable_lines = []
    saw_h1 = False
    for line in content.splitlines():
        stripped = line.strip()
        if not saw_h1 and stripped.startswith("# "):
            saw_h1 = True
            continue
        if any(stripped.startswith(key) for key in CONTEXT_NODE_METADATA_KEYS):
            continue
        readable_lines.append(line)
    return len("\n".join(readable_lines))


def _validate_agentskills_manifest(
    manifest: Any, spec_version: str
) -> Optional[Dict[str, Any]]:
    """
    Validate a skill's agentskills_manifest against the pinned agentskills.io/home spec.

    ENC-FTR-078 Phase-1 implementation pins spec version '0.1.0' and enforces the core
    invariants required by the agentskills.io common denominator: manifest must be a JSON
    object containing non-empty 'name', 'description', and 'version' string fields. When
    agentskills.io publishes a machine-readable schema for a given version, this function
    should be upgraded to run that schema validator.

    Returns:
        None on success. A dict of {code, message, details} on failure.
    """
    if not isinstance(manifest, dict):
        return {
            "code": "skill_agentskills_manifest_invalid",
            "message": "agentskills_manifest must be a JSON object",
            "details": {"measured_type": type(manifest).__name__},
        }
    if spec_version != AGENTSKILLS_SPEC_VERSION_DEFAULT:
        return {
            "code": "skill_agentskills_manifest_invalid",
            "message": (
                f"agentskills_spec_version '{spec_version}' is not supported by this "
                f"deploy. Supported versions: ['{AGENTSKILLS_SPEC_VERSION_DEFAULT}']."
            ),
            "details": {
                "pinned_version": AGENTSKILLS_SPEC_VERSION_DEFAULT,
                "requested_version": spec_version,
            },
        }
    required_keys = ("name", "description", "version")
    missing = [k for k in required_keys if not isinstance(manifest.get(k), str) or not manifest.get(k, "").strip()]
    if missing:
        return {
            "code": "skill_agentskills_manifest_invalid",
            "message": (
                f"agentskills_manifest missing required non-empty string keys: {missing}. "
                f"agentskills.io spec {AGENTSKILLS_SPEC_VERSION_DEFAULT} requires "
                f"name + description + version."
            ),
            "details": {
                "pinned_version": AGENTSKILLS_SPEC_VERSION_DEFAULT,
                "missing_keys": missing,
            },
        }
    return None

# ---------------------------------------------------------------------------
# Semantic handoff-detection patterns (ENC-FTR-077)
# ---------------------------------------------------------------------------

HANDOFF_TITLE_PATTERNS = [
    r'(?i)\bHANDOFF\b',
    r'(?i)\bDispatch\s+[A-Z]\b',
    r'(?i)GOVERNANCE_SYNC_REQUIRED',
    r'(?i)EXECUTION_REQUIRED',
    r'(?i)Coordination.*Handoff',
    r'(?i)Handoff.*dispatch',
]

HANDOFF_CONTENT_PATTERNS = [
    r'(?i)\baction_checklist\b',
    r'(?i)\bverification_criteria\b',
    r'(?i)\bprerequisite_state\b',
    r'(?i)##\s*Scope\s+Statement',
    r'(?i)##\s*Acceptance\s+Criteria.*dispatch',
]

# Required COE sections (compliance warnings, not hard blocks)
COE_REQUIRED_SECTIONS = [
    "## Root-Cause Analysis",
    "## Timeline",
    "## Remediation Status",
    "## Systemic Lessons",
    "## Outstanding Questions",
]

# ---------------------------------------------------------------------------
# Agent layer classification (ENC-TSK-E50 / ENC-TSK-E51)
# ---------------------------------------------------------------------------

AGENT_LAYERS = {"supervisor", "coord-lead", "dispatched-agent", "product-lead-terminal"}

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
            "t_counter_ms": int(t.get("t_counter_ms", 0)), "t_ddb_ms": int(st["ddb_ms"]),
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
# Module-level caches
# ---------------------------------------------------------------------------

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

# ---------------------------------------------------------------------------
# JWT / Auth (identical pattern to tracker_mutation)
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
    or None if the header is absent. Absence preserves today's unconditional-PATCH
    behavior for backward compatibility.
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


def _extract_if_none_match(event: Optional[Dict]) -> Optional[str]:
    """Extract the If-None-Match header value (ENC-TSK-P69 digest cache contract).

    Mirrors `_extract_if_match` (quotes stripped per ETag convention).
    Returns None when the header is absent.
    """
    if not event:
        return None
    headers = event.get("headers") or {}
    raw = headers.get("if-none-match") or headers.get("If-None-Match")
    if raw is None:
        return None
    raw = str(raw).strip()
    if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
        raw = raw[1:-1]
    return raw or None


# ---------------------------------------------------------------------------
# ENC-TSK-P70: content-hash / version precondition (FR-B1-9..12)
# ---------------------------------------------------------------------------

_PRECONDITION_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_PRECONDITION_VERSION_RE = re.compile(r"^[0-9]+$")


def _extract_precondition(event: Optional[Dict], body: Optional[Dict] = None) -> Optional[str]:
    """ENC-TSK-P70 AC-1: unified If-Match precondition extraction.

    Prefers the HTTP If-Match header (via `_extract_if_match`, which also strips
    ETag-style quoting); falls back to the body field `if_match` when the header
    is absent. Returns None when neither is present.
    """
    header_val = _extract_if_match(event)
    if header_val is not None:
        return header_val
    if body and isinstance(body, dict):
        body_val = body.get("if_match")
        if body_val is not None:
            body_val = str(body_val).strip()
            return body_val or None
    return None


def _classify_precondition(raw: str) -> Optional[str]:
    """ENC-TSK-P70 AC-1: classify a raw precondition token.

    Returns 'hash' for a 64-hex sha256 (^[0-9a-f]{64}$), 'version' for the
    ENC-TSK-L47 counter form (^[0-9]+$), or None when the shape matches neither
    (caller should reject 400 PRECONDITION_MALFORMED).
    """
    if _PRECONDITION_HASH_RE.match(raw):
        return "hash"
    if _PRECONDITION_VERSION_RE.match(raw):
        return "version"
    return None


def _derive_write_surface(event: Optional[Dict], claims: Optional[Dict]) -> str:
    """ENC-TSK-P70 AC-4: derive the caller surface for the LegacyWriteUnguarded metric.

    'lambda' for system/managed-token identities, 'mcp' for internal-key callers
    whose User-Agent or X-Write-Source header says mcp, 'pwa' for Cognito-session
    callers, else 'unknown'. Kept as a single small helper per AC-4.
    """
    claims = claims or {}
    auth_mode = str(claims.get("auth_mode") or "").strip().lower()
    if auth_mode == "managed-token":
        return "lambda"
    if auth_mode == "internal-key":
        headers = (event or {}).get("headers") or {}
        ua = str(headers.get("user-agent") or headers.get("User-Agent") or "").lower()
        write_source = str(
            headers.get("x-write-source") or headers.get("X-Write-Source") or ""
        ).lower()
        if "mcp" in ua or "mcp" in write_source:
            return "mcp"
        return "unknown"
    if _is_cognito_session(claims):
        return "pwa"
    return "unknown"


def _emit_legacy_write_unguarded_metric(project_id: str, surface: str) -> None:
    """ENC-TSK-P70 AC-4: fire-and-forget CloudWatch metric for unguarded writes.

    Emits Enceladus/Docstore LegacyWriteUnguarded (dims ProjectId, Surface) whenever
    a put/patch/append proceeds without a client-supplied precondition. Never raises —
    failures are logged at WARNING and swallowed so the request is never impacted.
    """
    try:
        cw = _get_cloudwatch()
        cw.put_metric_data(
            Namespace="Enceladus/Docstore",
            MetricData=[
                {
                    "MetricName": "LegacyWriteUnguarded",
                    "Dimensions": [
                        {"Name": "ProjectId", "Value": str(project_id or "unknown")},
                        {"Name": "Surface", "Value": str(surface or "unknown")},
                    ],
                    "Value": 1,
                    "Unit": "Count",
                }
            ],
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("[ENC-TSK-P70] LegacyWriteUnguarded metric emit failed (non-fatal): %s", exc)


def _emit_patch_section_outcome_metric(
    project_id: str,
    surface: str,
    outcome: str,
    *,
    patch_bytes: Optional[int] = None,
    document_bytes: Optional[int] = None,
) -> None:
    """ENC-TSK-P84 AC-1: fire-and-forget CloudWatch metrics for patch_section
    outcomes (Enceladus/Docstore, dims ProjectId + Surface). `outcome` is one
    of PatchSectionAccepted / PatchSectionRejected412 / PatchSectionRejected409
    / AnchorNotFound; `surface` MUST come from _derive_write_surface (the same
    normalizer ENC-TSK-P72 uses for the history-event `surface` field, so the
    metric dimension and the event field always agree). For the accepted
    outcome only, also emits EditCostRatio (as a statistic set over
    patch_bytes/document_bytes) plus plain PatchBytes/DocumentBytes values.
    All datapoints for one call are batched into a single put_metric_data
    call; failures are logged at WARNING and never raise — same fire-and-
    forget contract as _emit_legacy_write_unguarded_metric."""
    dims = [
        {"Name": "ProjectId", "Value": str(project_id or "unknown")},
        {"Name": "Surface", "Value": str(surface or "unknown")},
    ]
    metric_data = [
        {
            "MetricName": outcome,
            "Dimensions": dims,
            "Value": 1,
            "Unit": "Count",
        }
    ]
    if outcome == "PatchSectionAccepted":
        pb = int(patch_bytes or 0)
        db = int(document_bytes or 0)
        ratio = (pb / db) if db else 0.0
        metric_data.append(
            {
                "MetricName": "EditCostRatio",
                "Dimensions": dims,
                "StatisticValues": {
                    "SampleCount": 1,
                    "Sum": ratio,
                    "Minimum": ratio,
                    "Maximum": ratio,
                },
                "Unit": "None",
            }
        )
        metric_data.append(
            {"MetricName": "PatchBytes", "Dimensions": dims, "Value": pb, "Unit": "Bytes"}
        )
        metric_data.append(
            {"MetricName": "DocumentBytes", "Dimensions": dims, "Value": db, "Unit": "Bytes"}
        )
    try:
        cw = _get_cloudwatch()
        cw.put_metric_data(Namespace="Enceladus/Docstore", MetricData=metric_data)
    except Exception as exc:  # noqa: BLE001
        logger.warning("[ENC-TSK-P84] patch_section outcome metric emit failed (non-fatal): %s", exc)


def _extract_token(event: Dict) -> Optional[str]:
    headers = event.get("headers") or {}
    cookie_header = headers.get("cookie") or headers.get("Cookie") or ""
    cookie_parts: List[str] = []

    if cookie_header:
        cookie_parts.extend(part.strip() for part in cookie_header.split(";") if part.strip())

    # API Gateway HTTP API payload v2 may place cookies here instead of headers.cookie.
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
    """Authenticate request. Returns (claims, None) or (None, error_response)."""
    headers = event.get("headers") or {}
    if DOCUMENT_API_INTERNAL_API_KEYS:
        internal_key = (
            headers.get("x-coordination-internal-key")
            or headers.get("X-Coordination-Internal-Key")
            or ""
        )
        if internal_key and internal_key in DOCUMENT_API_INTERNAL_API_KEYS:
            if not _internal_key_has_scopes(internal_key, required_scopes):
                return None, _error(403, "Forbidden: internal key scope is insufficient for this operation.")
            return {"auth_mode": "internal-key", "sub": "internal-key"}, None

    cookie_header = headers.get("cookie") or headers.get("Cookie") or ""
    has_cookie_header = bool(cookie_header)
    cookie_names = [p.strip().split("=")[0] for p in cookie_header.split(";") if "=" in p] if cookie_header else []
    event_cookies = event.get("cookies") or []
    if isinstance(event_cookies, list):
        cookie_names.extend([p.split("=")[0] for p in event_cookies if isinstance(p, str) and "=" in p])
    elif isinstance(event_cookies, str) and "=" in event_cookies:
        cookie_names.append(event_cookies.split("=")[0])
    logger.info("auth debug: has_cookie_header=%s cookie_names=%s header_keys=%s",
                has_cookie_header, cookie_names, list(headers.keys()))
    token = _extract_token(event)
    if not token:
        logger.warning("auth: no enceladus_id_token found. cookie_names=%s", cookie_names)
        return None, _error(401, "Authentication required. Please sign in.")
    try:
        claims = _verify_token(token)
        # ENC-TSK-U19: this branch is the session cookie; the internal key returned above.
        refused = _cookie_write_refusal(event)
        return (None, refused) if refused else (claims, None)
    except ValueError as exc:
        logger.warning("auth failed: %s", exc)
        return None, _error(401, str(exc))


def _is_cognito_session(claims: Dict[str, Any]) -> bool:
    """Return True if the request was authenticated via a Cognito JWT cookie (not internal key)."""
    mode = str((claims or {}).get("auth_mode") or "").strip().lower()
    return mode not in ("internal-key", "managed-token")


# ---------------------------------------------------------------------------
# Project validation (fail-open, same as tracker_mutation)
# ---------------------------------------------------------------------------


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


# ---------------------------------------------------------------------------
# AWS clients (lazy singletons)
# ---------------------------------------------------------------------------

_ddb = None
_s3 = None
_cloudwatch = None


def _get_ddb():
    global _ddb
    if _ddb is None:
        _ddb = boto3.client(
            "dynamodb", region_name=DYNAMODB_REGION,
            config=Config(retries={"max_attempts": 3, "mode": "standard"}),
        )
        _wa_ddb_attach(_ddb)  # ENC-TSK-S26-0A
    return _ddb


def _get_s3():
    global _s3
    if _s3 is None:
        _s3 = boto3.client("s3")
    return _s3


_CONTENT_STORE = None


def _content_store(s3: Any = None):
    """DVP-TSK-B14 (isolation W4d): every agent-documents/ object access goes through content_store.

    CONTENT_STORE_MODE=dual writes the content bucket AND S3_BUCKET (legacy); CONTENT_STORE_READ=legacy keeps every
    read on S3_BUCKET until all writers are dual. legacy (default) is byte-identical to a raw s3 call. Bound to the
    given client (default _get_s3()); rebuilt if the client changes. mobile/v1/reference stays raw; governance/ has its
    own store (_governance_store).
    """
    global _CONTENT_STORE
    client = s3 if s3 is not None else _get_s3()
    if _CONTENT_STORE is None or _CONTENT_STORE.s3 is not client:
        try:
            from content_store import ContentStore  # shipped to the function root by .build_extras
        except ImportError:  # local tests: the canonical shared-layer copy
            from enceladus_shared.content_store import ContentStore
        env = dict(os.environ)
        env["LEGACY_BUCKET"] = S3_BUCKET
        _CONTENT_STORE = ContentStore.from_env(client, env)
    return _CONTENT_STORE


def _governance_store():
    """DVP-TSK-B44 (isolation W4i-2): every governance/live read goes through content_store's governance store.

    governance/ is ONE shared corpus held in the PROD content bucket on both planes, with UNPREFIXED keys (io,
    DOC-EF4BC758CCC9), so the store takes GOVERNANCE_CONTENT_BUCKET -- never the per-environment CONTENT_BUCKET -- and
    S3_GOVERNANCE_PREFIX is unprefixed on gamma too. This function runs CONTENT_STORE_MODE=dual with CONTENT_STORE_READ
    unset (agent-documents reads are content-first since B17), so the governance reads are pinned independently with
    GOVERNANCE_STORE_READ=legacy: they stay raw calls on S3_BUCKET until the governance flip. Built per call.
    """
    try:
        from content_store import ContentStore  # shipped to the function root by .build_extras
    except ImportError:  # local tests: the canonical shared-layer copy
        from enceladus_shared.content_store import ContentStore
    return ContentStore.governance_from_env(_get_s3(), S3_BUCKET)


def _get_cloudwatch():
    """ENC-TSK-P70 AC-4: lazy singleton with a short fast-fail timeout — the
    LegacyWriteUnguarded metric is fire-and-forget and must never slow a request."""
    global _cloudwatch
    if _cloudwatch is None:
        _cloudwatch = boto3.client(
            "cloudwatch", region_name=DYNAMODB_REGION,
            config=Config(connect_timeout=1, read_timeout=1, retries={"max_attempts": 1}),
        )
    return _cloudwatch


def _now_z() -> str:
    return dt.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")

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
_S28_PK = "document_id"  # table hash-key attribute name
_S28_SK = ""  # table range-key attribute name ("" when the table is hash-only)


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
# Markdown compliance scoring (warn-only in v0.3)
# ---------------------------------------------------------------------------


def _fenced_line_set(lines: List[str]) -> Tuple[set, List[str]]:
    """Pre-scan to identify line indices inside fenced code blocks.

    Returns (set of 0-based indices inside fences, list of fence warnings).
    ENC-LSN-026: enables other compliance rules to skip fenced content,
    preventing false-positive pipe-table and heading warnings on YAML blocks.
    """
    fenced: set = set()
    warnings: List[str] = []
    in_fence = False
    fence_start = 0
    for idx, line in enumerate(lines):
        if not line.strip().startswith("```"):
            if in_fence:
                fenced.add(idx)
            continue
        if not in_fence:
            in_fence = True
            fence_start = idx
            lang = line.strip()[3:].strip()
            if not lang:
                warnings.append(
                    f"Code fence at line {idx + 1} should include a language identifier."
                )
            fenced.add(idx)  # opening fence line itself
        else:
            fenced.add(idx)  # closing fence line
            in_fence = False
    if in_fence:
        warnings.append(f"Unclosed code fence opened at line {fence_start + 1}.")
    return fenced, warnings


def _is_heading(line: str) -> Optional[Tuple[int, str]]:
    m = re.match(r"^(#{1,6})\s+(.+?)\s*$", line)
    if not m:
        return None
    return len(m.group(1)), m.group(2).strip()


def _is_list_item(line: str) -> Optional[Tuple[int, str]]:
    m = re.match(r"^(\s*)([-*+])\s+.+$", line)
    if not m:
        return None
    return len(m.group(1)), m.group(2)


def _is_table_divider(line: str) -> bool:
    # Valid markdown table divider: | --- | :---: | ---: |
    return bool(re.match(r"^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)+\|?\s*$", line))


@_wa_timed("t_compliance_ms")
def _evaluate_markdown_compliance(content: str, document_subtype: str = "") -> Dict[str, Any]:
    warnings: List[str] = []
    lines = content.splitlines()

    # ENC-FTR-078 AC-20: subtype-aware compliance gates. Context-nodes are
    # intentionally terse (cap 2048 chars); skills carry their canonical spec
    # in full_description rather than the content body. For these two subtypes
    # we skip the title-format and metadata-block warnings to avoid penalizing
    # field-based structure. The remaining structural rules (fences, heading
    # hierarchy, list markers, table dividers, alerts) still apply.
    _FTR078_RELAXED_STRUCTURE = {"context-node", "skill"}
    _relax_title_and_metadata = document_subtype in _FTR078_RELAXED_STRUCTURE

    # Pre-scan: identify fenced code block boundaries (ENC-LSN-026).
    # Other rules skip lines inside fences to prevent false positives
    # on YAML blocks, code samples, etc.
    fenced_lines, fence_warnings = _fenced_line_set(lines)
    warnings.extend(fence_warnings)

    # Rule 1 + 7: title and metadata block.
    first_non_empty_idx = None
    for idx, line in enumerate(lines):
        if line.strip():
            first_non_empty_idx = idx
            break
    if first_non_empty_idx is None:
        warnings.append("Document is empty.")
    elif not _relax_title_and_metadata:
        first_line = lines[first_non_empty_idx]
        if not re.match(r"^#\s+\S+", first_line):
            warnings.append("First non-empty line should be a level-1 title heading ('# ...').")
        elif not re.match(
            r"^#\s+([A-Z]{3}-(?:TSK|ISS|FTR)-\d{3}(?:-[0-9][A-Z])?|DOC-[A-Z0-9]{6,})\s+.+$",
            first_line,
        ):
            warnings.append(
                "Title should follow '# {ITEM_ID} Title' (e.g., '# DVP-TSK-123 Name')."
            )

    if not _relax_title_and_metadata:
        metadata_window = "\n".join(lines[: min(len(lines), 30)])
        for field in ("Project", "Related", "Created", "Author"):
            if f"**{field}**:" not in metadata_window:
                warnings.append(f"Metadata block missing '**{field}**:' near top of document.")

    # Rule 1: heading hierarchy (skip fenced lines — ENC-LSN-026).
    last_level = 0
    h1_count = 0
    for idx, line in enumerate(lines, start=1):
        if (idx - 1) in fenced_lines:
            continue
        parsed = _is_heading(line)
        if not parsed:
            continue
        level, _text = parsed
        if level == 1:
            h1_count += 1
            if idx != (first_non_empty_idx or 0) + 1:
                warnings.append("Level-1 heading should only appear at document start.")
        if last_level and (level - last_level) > 1:
            warnings.append(
                f"Heading level jump detected at line {idx} (h{last_level} -> h{level})."
            )
        last_level = level
    if h1_count > 1:
        warnings.append("Multiple level-1 headings found; use exactly one document title.")

    # Rule 3: fenced code block warnings (now handled by _fenced_line_set pre-scan above).

    # Rule 5: list marker consistency inside contiguous list blocks per indentation level.
    active_markers: Dict[int, str] = {}
    for idx, line in enumerate(lines, start=1):
        parsed = _is_list_item(line)
        if not parsed:
            active_markers = {}
            continue
        indent, marker = parsed
        existing = active_markers.get(indent)
        if existing is None:
            active_markers[indent] = marker
        elif existing != marker:
            warnings.append(
                f"Inconsistent list marker at line {idx} for indent {indent} (expected '{existing}', found '{marker}')."
            )

    # Rule 2: table header/divider structure (skip fenced lines — ENC-LSN-026).
    for idx in range(len(lines) - 1):
        if idx in fenced_lines:
            continue
        current = lines[idx]
        nxt = lines[idx + 1]
        if "|" not in current:
            continue
        if _is_table_divider(nxt):
            continue
        # Only warn when it looks like a table header row.
        if current.strip().startswith("|") and current.strip().endswith("|"):
            warnings.append(
                f"Possible table header at line {idx + 1} missing valid divider row at line {idx + 2}."
            )

    # Rule 4 (alerts): warn-only heuristic (skip fenced lines — ENC-LSN-026).
    for idx, line in enumerate(lines, start=1):
        if (idx - 1) in fenced_lines:
            continue
        if "[!" in line and not re.search(r"^\s*>\s*\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*$", line):
            warnings.append(f"Malformed alert syntax at line {idx}.")

    # COE-specific section warnings (ENC-FTR-077): warn when required sections
    # are missing. These are advisory, not hard blocks.
    if document_subtype == "coe":
        content_lower = content.lower()
        for section in COE_REQUIRED_SECTIONS:
            if section.lower() not in content_lower:
                warnings.append(f"COE document missing recommended section: '{section}'.")

    warnings = warnings[:MAX_COMPLIANCE_WARNINGS]
    score = max(0, 100 - (len(warnings) * 10))
    return {
        "compliance_score": score,
        "compliance_warnings": warnings,
    }


# ---------------------------------------------------------------------------
# Reply block / append frontmatter validation (ENC-TSK-E50 / ENC-TSK-E51)
# ---------------------------------------------------------------------------


def _parse_reply_frontmatter(text: str) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
    """Parse YAML-like frontmatter from append_content text.

    Expects the text to start with ``---`` followed by key: value lines and a
    closing ``---``.  Returns (parsed_dict, None) on success or
    (None, error_message) on failure.
    """
    stripped = text.lstrip("\n")
    if not stripped.startswith("---"):
        return None, "append_content must start with a '---' frontmatter block"

    # Split on '---' markers: first element is empty (before first ---),
    # second element is the frontmatter body, remainder is content.
    parts = stripped.split("---", 2)
    if len(parts) < 3:
        return None, "frontmatter block is missing closing '---' delimiter"

    fm_body = parts[1].strip()
    if not fm_body:
        return None, "frontmatter block is empty"

    result: Dict[str, str] = {}
    for line in fm_body.splitlines():
        line = line.strip()
        if not line:
            continue
        colon_idx = line.find(":")
        if colon_idx < 0:
            return None, f"frontmatter line is not a valid key: value pair: '{line}'"
        key = line[:colon_idx].strip()
        value = line[colon_idx + 1:].strip()
        result[key] = value

    return result, None


def _validate_reply_block(
    frontmatter: Dict[str, str],
    *,
    require_handoff_ref: bool = False,
) -> Optional[str]:
    """Validate reply block frontmatter fields.

    Returns None on success or an error message string on failure.
    ``require_handoff_ref`` controls whether ``originating_handoff_ref`` is
    mandatory (True for handoff documents, False for wave documents).
    """
    # reply_author
    author = frontmatter.get("reply_author", "").strip()
    if not author:
        return "reply_author is required and must be non-empty"

    # reply_timestamp — must be valid ISO 8601
    ts = frontmatter.get("reply_timestamp", "").strip()
    if not ts:
        return "reply_timestamp is required"
    try:
        dt.datetime.fromisoformat(ts)
    except (ValueError, TypeError):
        return f"reply_timestamp is not a valid ISO 8601 timestamp: '{ts}'"

    # agent_layer
    layer = frontmatter.get("agent_layer", "").strip()
    if not layer:
        return "agent_layer is required"
    if layer not in AGENT_LAYERS:
        return (
            f"agent_layer '{layer}' is not valid. "
            f"Must be one of: {', '.join(sorted(AGENT_LAYERS))}"
        )

    # originating_handoff_ref — required only for handoff subtype
    if require_handoff_ref:
        ref = frontmatter.get("originating_handoff_ref", "").strip()
        if not ref:
            return "originating_handoff_ref is required for handoff reply blocks"
        if not ref.startswith("DOC-"):
            return (
                f"originating_handoff_ref must start with 'DOC-', got: '{ref}'"
            )

    return None


# ---------------------------------------------------------------------------
# Response helpers
# ---------------------------------------------------------------------------


def _cors_headers() -> Dict[str, str]:
    return {
        "Access-Control-Allow-Origin": CORS_ORIGIN,
        "Access-Control-Allow-Methods": "PUT, GET, PATCH, DELETE, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Cookie, X-Coordination-Internal-Key",
        "Access-Control-Allow-Credentials": "true",
    }


def _response(status_code: int, body: Any) -> Dict:
    return {
        "statusCode": status_code,
        "headers": {
            **_cors_headers(),
            "Content-Type": "application/json",
            "Cache-Control": "no-cache, no-store, must-revalidate",
        },
        "body": json.dumps(body),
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


# ---------------------------------------------------------------------------
# S3 helpers
# ---------------------------------------------------------------------------


def _s3_key(project_id: str, document_id: str) -> str:
    return f"{S3_PREFIX}/{project_id}/{document_id}.md"


def _is_allowed_file_name(file_name: str) -> bool:
    name = str(file_name or "").strip()
    if not name:
        return False
    lower_name = name.lower()
    return any(lower_name.endswith(ext) for ext in ALLOWED_FILE_EXTENSIONS)


@_wa_timed("t_s3_ms")
def _upload_content(
    project_id: str, document_id: str, content: str, version: Optional[int] = None,
) -> Tuple[str, str, int]:
    """Upload .md content to S3. Returns (s3_key, content_hash, size_bytes).

    ENC-TSK-P72 AC-4: when `version` is given (every real call site passes
    it — put's create version=1, and _handle_patch's unguarded content/
    append_content branches pass current_version + 1), also writes the
    immutable versions/{document_id}/{version}.md snapshot. Kept optional
    (not folded silently) so the many existing tests across this file that
    `@patch.object(document_api, "_upload_content", ...)` at the module
    level — replacing this whole function, version write included — keep
    working unchanged; the ENC-TSK-P70 staged-write sibling
    (_upload_content_staged) already always writes its version key the same
    way for the guarded path.
    """
    s3 = _get_s3()
    key = _s3_key(project_id, document_id)
    content_bytes = content.encode("utf-8")
    content_hash = hashlib.sha256(content_bytes).hexdigest()
    size_bytes = len(content_bytes)

    _content_store(s3).put_object(
        key,
        content_bytes,
        ContentType="text/markdown; charset=utf-8",
        CacheControl="max-age=0, s-maxage=300, must-revalidate",
    )
    if version is not None:
        _put_version_object_immutable(s3, _staging_s3_key(project_id, document_id, version), content_bytes)
    return key, content_hash, size_bytes


# ---------------------------------------------------------------------------
# ENC-TSK-P70 AC-3: staged content write for guarded (precondition-bearing)
# writes. Ordering: caller writes the body to the staging key BEFORE the
# guarded DynamoDB conditional UpdateItem runs, then either promotes the
# staging key to the canonical key (condition succeeded) or deletes the
# staging key best-effort (ConditionalCheckFailedException). This avoids the
# canonical-key clobber a losing racer would otherwise cause by writing
# directly to the shared canonical key ahead of an uncertain conditional
# write. Unguarded (no precondition) writes are unaffected — they keep using
# `_upload_content` straight to the canonical key per AC-4.
# ---------------------------------------------------------------------------


def _staging_s3_key(project_id: str, document_id: str, next_version: int) -> str:
    """BRD FR-B2-6 staging key: {S3_PREFIX}/{project_id}/versions/{document_id}/{next_version}.md"""
    return f"{S3_PREFIX}/{project_id}/versions/{document_id}/{next_version}.md"


def _put_version_object_immutable(s3: Any, key: str, content_bytes: bytes) -> None:
    """ENC-TSK-P72 AC-4: version snapshot objects are never overwritten. Tries
    PutObject with IfNoneMatch='*' (S3 conditional write — fails with
    PreconditionFailed/412 if the key already exists); older botocore/moto
    reject the IfNoneMatch kwarg outright (TypeError / ParamValidationError),
    so that path falls back to a HeadObject existence check before an
    unconditional put. Either way, an existing object under this key is never
    overwritten — a collision is logged and swallowed (the DynamoDB
    conditional write is what actually arbitrates who gets a given version
    number; this is defense in depth, not the primary guard).
    """
    store = _content_store(s3)  # DVP-TSK-B14: dual mode writes legacy first (it arbitrates IfNoneMatch), then content
    try:
        store.put_object(
            key,
            content_bytes,
            ContentType="text/markdown; charset=utf-8",
            CacheControl="max-age=0, s-maxage=300, must-revalidate",
            IfNoneMatch="*",
        )
        return
    except TypeError:
        pass  # IfNoneMatch not supported by this botocore/mock — fall through.
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code in ("PreconditionFailed", "412"):
            logger.warning("[ENC-TSK-P72] version object already exists, not overwritten: key=%s", key)
            return
        if code not in ("InvalidRequest", "NotImplemented", "UnknownParameter"):
            raise
        # Parameter unsupported by this endpoint — fall through to the
        # HeadObject-then-put fallback below.

    try:
        store.head_object(key)
        logger.warning("[ENC-TSK-P72] version object already exists, not overwritten: key=%s", key)
        return
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") not in ("404", "NoSuchKey", "NotFound"):
            raise
    except Exception:  # noqa: BLE001
        pass
    store.put_object(
        key,
        content_bytes,
        ContentType="text/markdown; charset=utf-8",
        CacheControl="max-age=0, s-maxage=300, must-revalidate",
    )


@_wa_timed("t_s3_ms")
def _upload_content_staged(
    project_id: str, document_id: str, content: str, next_version: int,
) -> Tuple[str, str, int]:
    """Upload .md content to the version-suffixed staging key (AC-4: this key
    IS the permanent version snapshot once promoted — see _promote_staged_content).
    Returns (staging_s3_key, content_hash, size_bytes). Caller promotes or
    deletes it."""
    s3 = _get_s3()
    key = _staging_s3_key(project_id, document_id, next_version)
    content_bytes = content.encode("utf-8")
    content_hash = hashlib.sha256(content_bytes).hexdigest()
    size_bytes = len(content_bytes)

    _put_version_object_immutable(s3, key, content_bytes)
    return key, content_hash, size_bytes


def _promote_staged_content(staging_key: str, project_id: str, document_id: str) -> str:
    """Copy the staging object onto the canonical key after a guarded conditional
    write succeeds. Returns the canonical s3_key."""
    canonical_key = _s3_key(project_id, document_id)
    _content_store().copy_object(
        staging_key,
        canonical_key,
        ContentType="text/markdown; charset=utf-8",
        CacheControl="max-age=0, s-maxage=300, must-revalidate",
        MetadataDirective="REPLACE",
    )
    return canonical_key


def _delete_s3_object_best_effort(key: str) -> None:
    """Delete an orphaned staging object after a lost conditional-write race.
    Never raises — logs the orphan key at WARNING if deletion fails."""
    try:
        _content_store().delete_object(key)
    except Exception as exc:  # noqa: BLE001
        logger.warning("[ENC-TSK-P70] orphaned staging object left behind (delete failed): key=%s err=%s", key, exc)


def _get_content(
    project_id: str,
    document_id: str,
    stored_s3_key: Optional[str] = None,
    stored_s3_bucket: Optional[str] = None,
) -> Optional[str]:
    """Download .md content from S3. Returns content string or None.

    ENC-TSK-M59 / ENC-ISS-526: the env-prefixed computed key is authoritative,
    but gamma's documents table carries rows cloned from prod whose s3_key
    points at the unprefixed prod path and whose bodies were never provisioned
    into the gamma prefix. When the computed key is absent and the record's
    stored s3_key names a different location, fall back to a read-only fetch
    of the stored location, then lazily copy the body to the computed key so
    the env prefix self-provisions. The fallback swallows AccessDenied so the
    Lambda stays safe to deploy ahead of the IAM read grant.
    """
    s3 = _get_s3()  # raw: the exception classes and the stored-bucket fallback (it targets whatever bucket the record names)
    store = _content_store(s3)
    key = _s3_key(project_id, document_id)
    try:
        resp = store.get_object(key)
        return resp["Body"].read().decode("utf-8")
    except s3.exceptions.NoSuchKey:
        pass
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchKey":
            raise

    fallback_key = str(stored_s3_key or "").strip()
    fallback_bucket = str(stored_s3_bucket or "").strip() or S3_BUCKET
    if not fallback_key or (fallback_bucket == S3_BUCKET and fallback_key == key):
        return None
    try:
        resp = s3.get_object(Bucket=fallback_bucket, Key=fallback_key)
        content = resp["Body"].read().decode("utf-8")
    except s3.exceptions.NoSuchKey:
        return None
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("NoSuchKey", "AccessDenied", "403"):
            logger.warning(
                "stored-s3_key fallback read failed for %s (s3://%s/%s): %s",
                document_id, fallback_bucket, fallback_key,
                exc.response["Error"]["Code"],
            )
            return None
        raise

    try:
        store.put_object(
            key,
            content.encode("utf-8"),
            ContentType="text/markdown; charset=utf-8",
            CacheControl="max-age=0, s-maxage=300, must-revalidate",
        )
        logger.info(
            "lazily provisioned %s into s3://%s/%s from s3://%s/%s",
            document_id, S3_BUCKET, key, fallback_bucket, fallback_key,
        )
    except Exception as exc:
        logger.warning(
            "lazy provision of %s to s3://%s/%s failed: %s",
            document_id, S3_BUCKET, key, exc,
        )
    return content


# ---------------------------------------------------------------------------
# DynamoDB helpers
# ---------------------------------------------------------------------------


def _serialize_list(items: List[str]) -> Dict:
    return {"L": [{"S": s} for s in items]}


def _extract_provenance_fields(body: Dict) -> Dict[str, Any]:
    """Validate + serialize the optional HCE/GDMP provenance fields.

    ENC-TSK-C08 / ENC-FTR-064 / ENC-FTR-065. Shared by PUT and PATCH so the
    persisted shape stays identical. Returns {"item_fields": {...}} on success
    (only keys actually present in `body` are returned) or {"error": msg}.
    """
    out: Dict[str, Dict] = {}
    for list_field in ("informed_by", "consolidated_from"):
        if list_field in body:
            val = body[list_field]
            if not isinstance(val, list):
                return {"error": f"'{list_field}' must be an array of record IDs."}
            cleaned = [str(v).strip() for v in val[:MAX_RELATED_ITEMS] if str(v).strip()]
            out[list_field] = _serialize_list(cleaned)
    if "proposed_by" in body:
        proposer = str(body["proposed_by"]).strip()
        if proposer:
            out["proposed_by"] = {"S": proposer}
    if "fsrs_initial_stability" in body:
        try:
            s0 = float(body["fsrs_initial_stability"])
        except (TypeError, ValueError):
            return {"error": "'fsrs_initial_stability' must be numeric."}
        if s0 < 0:
            return {"error": "'fsrs_initial_stability' must be non-negative."}
        out["fsrs_initial_stability"] = {"N": str(s0)}
    return {"item_fields": out}


def _deserialize_list(attr: Dict) -> List[str]:
    if not attr or "L" not in attr:
        return []
    return [item.get("S", "") for item in attr["L"] if "S" in item]


def _deserialize_item(item: Dict) -> Dict[str, Any]:
    """Convert DynamoDB typed map to plain dict."""
    result = {}
    for k, v in item.items():
        if "S" in v:
            result[k] = v["S"]
        elif "N" in v:
            result[k] = int(v["N"]) if "." not in v["N"] else float(v["N"])
        elif "L" in v:
            result[k] = _deserialize_list(v)
        elif "BOOL" in v:
            result[k] = v["BOOL"]
        elif "NULL" in v:
            result[k] = None
    return result


# ---------------------------------------------------------------------------
# Primary reference reconciliation (project reference + governance files)
# ---------------------------------------------------------------------------


def _keywords_lower_set(value: Any) -> set[str]:
    if not isinstance(value, list):
        return set()
    out: set[str] = set()
    for entry in value:
        text = str(entry).strip().lower()
        if text:
            out.add(text)
    return out


def _merge_keywords(existing: Any, required: List[str]) -> List[str]:
    merged = _keywords_lower_set(existing)
    for kw in required:
        text = str(kw).strip().lower()
        if text:
            merged.add(text)
    return sorted(merged)


# ENC-TSK-L07 (B63 AC-7 / B65 AC-5/AC-7): minimal ID-prefix -> tracker record_type
# map, just enough to route a related_items reverse-edge write to the right SK.
_L07_ID_SEGMENT_TO_TYPE = {"TSK": "task", "ISS": "issue", "FTR": "feature", "LSN": "lesson", "PLN": "plan"}


def _mirror_related_items_to_tracker(
    project_id: str, document_id: str, old_items: Optional[List[str]], new_items: Optional[List[str]]
) -> None:
    """Mirror newly-added document related_items onto each target tracker
    record's related_document_ids (B65 AC-5/AC-7). Best-effort and non-blocking:
    the document write is already the source of truth by the time this runs;
    a missing/unknown target or a target on another project is skipped, and an
    already-present back-reference is a silent, atomic no-op (contains-check
    ConditionExpression — same pattern as tracker_mutation's reverse-edge write)."""
    old_set = set(old_items or [])
    added = [str(i).strip().upper() for i in (new_items or []) if str(i).strip() and str(i).strip().upper() not in old_set]
    if not added:
        return
    ddb = _get_ddb()
    now = _now_z()
    for target_id in added:
        parts = target_id.split("-")
        if len(parts) < 2:
            continue
        target_type = _L07_ID_SEGMENT_TO_TYPE.get(parts[1])
        if not target_type:
            continue
        target_sk = f"{target_type}#{target_id}"
        try:
            ddb.update_item(
                TableName=TRACKER_TABLE,
                Key={"project_id": {"S": project_id}, "record_id": {"S": target_sk}},
                UpdateExpression=(
                    "SET write_kind = :wk, related_document_ids = list_append(if_not_exists(related_document_ids, :empty), :new), "
                    "updated_at = :now"
                ),
                ConditionExpression=(
                    "attribute_not_exists(related_document_ids) OR NOT contains(related_document_ids, :did)"
                ),
                ExpressionAttributeValues={
                    ":wk": {"S": "governed"},
                    ":empty": {"L": []},
                    ":new": {"L": [{"S": document_id}]},
                    ":did": {"S": document_id},
                    ":now": {"S": now},
                },
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                continue  # target already carries the back-reference — idempotent no-op
            logger.warning(
                "[ENC-TSK-L07] related_document_ids mirror failed %s -> %s: %s",
                document_id, target_id, exc,
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "[ENC-TSK-L07] related_document_ids mirror failed %s -> %s: %s",
                document_id, target_id, exc,
            )


def _query_project_documents(project_id: str) -> List[Dict[str, Any]]:
    ddb = _get_ddb()
    params: Dict[str, Any] = {
        "TableName": DOCUMENTS_TABLE,
        "IndexName": "project-updated-index",
        "KeyConditionExpression": "project_id = :pid",
        "ExpressionAttributeValues": {":pid": {"S": project_id}},
        "ScanIndexForward": False,
    }
    out: List[Dict[str, Any]] = []
    while True:
        resp = ddb.query(**params)
        out.extend(_deserialize_item(item) for item in resp.get("Items", []))
        lek = resp.get("LastEvaluatedKey")
        if not lek:
            break
        params["ExclusiveStartKey"] = lek
    return out


def _stable_doc_id(seed: str) -> str:
    digest = hashlib.sha1(seed.encode("utf-8")).hexdigest()[:12].upper()
    return f"DOC-{digest}"


@_wa_timed("t_s3_ms")
def _put_document_content_bytes(
    project_id: str,
    document_id: str,
    content_bytes: bytes,
) -> Tuple[str, str, int]:
    key = _s3_key(project_id, document_id)
    content_hash = hashlib.sha256(content_bytes).hexdigest()
    size_bytes = len(content_bytes)
    _content_store().put_object(
        key,
        content_bytes,
        ContentType="text/markdown; charset=utf-8",
        CacheControl="max-age=0, s-maxage=300, must-revalidate",
    )
    return key, content_hash, size_bytes


def _upsert_synced_document(
    *,
    existing: Optional[Dict[str, Any]],
    project_id: str,
    file_name: str,
    title: str,
    description: str,
    keywords: List[str],
    content_bytes: bytes,
) -> None:
    now = _now_z()
    ddb = _get_ddb()
    document_id = (existing or {}).get("document_id") or _stable_doc_id(f"{project_id}:{file_name}")

    s3_key, content_hash, size_bytes = _put_document_content_bytes(project_id, document_id, content_bytes)

    if existing:
        # ENC-ISS-281 / ENC-LSN-044: do not let an S3/governance sync silently
        # resurrect a document that a separate caller has moved to a terminal
        # state (deleted/archived). The sync is background work; the terminal
        # state was an explicit governance decision and wins.
        try:
            ddb.update_item(
                TableName=DOCUMENTS_TABLE,
                Key={"document_id": {"S": document_id}},
                UpdateExpression=(
                    "SET write_kind = :wk, title = :title, description = :desc, file_name = :fn, "
                    "s3_bucket = :sb, s3_key = :sk, content_type = :ct, "
                    "content_hash = :hash, size_bytes = :size, keywords = :kw, "
                    "updated_at = :ts, #status = :status, "
                    "record_type = if_not_exists(record_type, :rtype), "
                    "#ver = if_not_exists(#ver, :zero) + :one"
                ),
                ConditionExpression=(
                    "attribute_not_exists(#status) "
                    "OR (#status <> :deleted AND #status <> :archived)"
                ),
                ExpressionAttributeNames={
                    "#status": "status",
                    "#ver": "version",
                },
                ExpressionAttributeValues={
                    ":wk": {"S": "governed"},
                    ":title": {"S": title},
                    ":desc": {"S": description},
                    ":fn": {"S": file_name},
                    ":sb": {"S": S3_BUCKET},
                    ":sk": {"S": s3_key},
                    ":ct": {"S": "text/markdown"},
                    ":hash": {"S": content_hash},
                    ":size": {"N": str(size_bytes)},
                    ":kw": _serialize_list(keywords),
                    ":ts": {"S": now},
                    ":status": {"S": "active"},
                    ":zero": {"N": "0"},
                    ":one": {"N": "1"},
                    # ENC-PLN-014 / ENC-FTR-065: backfill record_type on existing sync docs
                    ":rtype": {"S": "document"},
                    ":deleted": {"S": "deleted"},
                    ":archived": {"S": "archived"},
                },
            )
        except ddb.exceptions.ConditionalCheckFailedException:
            logger.warning(
                "document_api: sync upsert skipped for %s — existing status is terminal (deleted/archived)",
                document_id,
            )
        return

    item = {
        "document_id": {"S": document_id},
        "project_id": {"S": project_id},
        "title": {"S": title},
        "description": {"S": description},
        "file_name": {"S": file_name},
        "s3_bucket": {"S": S3_BUCKET},
        "s3_key": {"S": s3_key},
        "content_type": {"S": "text/markdown"},
        "content_hash": {"S": content_hash},
        "size_bytes": {"N": str(size_bytes)},
        "related_items": _serialize_list([]),
        "keywords": _serialize_list(keywords),
        "created_by": {"S": SYNC_CREATED_BY},
        "created_at": {"S": now},
        "updated_at": {"S": now},
        "status": {"S": "active"},
        "version": {"N": "1"},
        # ENC-PLN-014 / ENC-FTR-065: stamp record_type so graph_sync can route
        # document mutations through _process_record / _reconcile_edges.
        "record_type": {"S": "document"},
        "write_kind": {"S": "governed"},  # ENC-TSK-S47-0B
    }
    try:
        ddb.put_item(
            TableName=DOCUMENTS_TABLE,
            Item=item,
            ConditionExpression="attribute_not_exists(document_id)",
        )
    except ddb.exceptions.ConditionalCheckFailedException:
        # Concurrent creation path: convert this attempt into an update.
        resp = ddb.get_item(
            TableName=DOCUMENTS_TABLE,
            Key={"document_id": {"S": document_id}},
            ConsistentRead=True,
        )
        current = _deserialize_item(resp.get("Item", {}))
        if current:
            _upsert_synced_document(
                existing=current,
                project_id=project_id,
                file_name=file_name,
                title=title,
                description=description,
                keywords=keywords,
                content_bytes=content_bytes,
            )


def _sync_project_reference_document(project_id: str) -> None:
    ddb = _get_ddb()
    ref_row = ddb.get_item(
        TableName=TRACKER_TABLE,
        Key={
            "project_id": {"S": project_id},
            "record_id": {"S": f"reference#{project_id}"},
        },
        ConsistentRead=True,
    ).get("Item")

    if not ref_row:
        logger.info("project reference sync skipped (no tracker row): project=%s", project_id)
        return

    ref_meta = _deserialize_item(ref_row)
    s3_bucket = str(ref_meta.get("s3_bucket") or S3_BUCKET)
    s3_key = str(ref_meta.get("s3_key") or f"{S3_REFERENCE_PREFIX.rstrip('/')}/{project_id}.md")

    docs = _query_project_documents(project_id)
    by_keyword = [
        doc for doc in docs
        if PROJECT_REFERENCE_KEYWORD in _keywords_lower_set(doc.get("keywords"))
    ]
    canonical_file = f"{project_id}-reference.md"
    canonical = [d for d in by_keyword if str(d.get("file_name") or "").strip() == canonical_file]
    if canonical:
        existing = canonical[0]
    else:
        by_title = [
            d for d in by_keyword
            if "project reference" in str(d.get("title") or "").strip().lower()
        ]
        existing = by_title[0] if by_title else (by_keyword[0] if by_keyword else None)

    # Always hash-check against the current S3 object body (tracker metadata can lag).
    body = _get_s3().get_object(Bucket=s3_bucket, Key=s3_key)["Body"].read()
    body_hash = hashlib.sha256(body).hexdigest()

    if existing and str(existing.get("content_hash") or "") == body_hash:
        return

    default_title = f"{project_id} Project Reference"
    title = str((existing or {}).get("title") or default_title).strip()
    file_name = str((existing or {}).get("file_name") or f"{project_id}-reference.md").strip()
    description = str((existing or {}).get("description") or "Canonical project reference document.").strip()
    keywords = _merge_keywords(
        (existing or {}).get("keywords", []),
        ["reference", PROJECT_REFERENCE_KEYWORD, project_id],
    )

    _upsert_synced_document(
        existing=existing,
        project_id=project_id,
        file_name=file_name,
        title=title,
        description=description,
        keywords=keywords,
        content_bytes=body,
    )


def _list_governance_live_files() -> List[str]:
    prefix = S3_GOVERNANCE_PREFIX.rstrip("/") + "/"
    files: List[str] = []
    for key in _governance_store().list_keys(prefix):
        key = str(key or "")
        if not key.startswith(prefix):
            continue
        rel = key[len(prefix):]
        if not rel or rel.endswith("/"):
            continue
        files.append(rel)
    return sorted(set(files))


def _sync_governance_documents() -> None:
    docs = _query_project_documents(GOVERNANCE_PROJECT_ID)
    doc_by_file: Dict[str, Dict[str, Any]] = {}
    for doc in docs:
        file_name = str(doc.get("file_name") or "").strip()
        if not file_name:
            continue
        kws = _keywords_lower_set(doc.get("keywords"))
        title = str(doc.get("title") or "")
        if GOVERNANCE_KEYWORD in kws or title.startswith("Governance:"):
            doc_by_file[file_name] = doc

    for rel_file in _list_governance_live_files():
        key = f"{S3_GOVERNANCE_PREFIX.rstrip('/')}/{rel_file}"
        existing = doc_by_file.get(rel_file)

        # Fast path: compare metadata hash when available.
        metadata_hash = ""
        try:
            head = _governance_store().head_object(key)
            metadata_hash = str((head.get("Metadata") or {}).get("content_sha256") or "").strip()
        except Exception as exc:
            logger.warning("governance sync head_object failed for %s: %s", key, exc)

        if existing and metadata_hash and str(existing.get("content_hash") or "") == metadata_hash:
            continue

        body = _governance_store().read_bytes(key)
        content_hash = hashlib.sha256(body).hexdigest()
        if existing and str(existing.get("content_hash") or "") == content_hash:
            continue

        title = str((existing or {}).get("title") or f"Governance: {rel_file}").strip()
        file_name = str((existing or {}).get("file_name") or rel_file).strip()
        description = str(
            (existing or {}).get("description")
            or "Authoritative Enceladus governance file."
        ).strip()
        keywords = _merge_keywords(
            (existing or {}).get("keywords", []),
            ["coordination", "enceladus", "governance", GOVERNANCE_KEYWORD, "mcp"],
        )

        _upsert_synced_document(
            existing=existing,
            project_id=GOVERNANCE_PROJECT_ID,
            file_name=file_name,
            title=title,
            description=description,
            keywords=keywords,
            content_bytes=body,
        )


def _sync_primary_reference_documents(project_id: str, keyword: str) -> None:
    key = str(keyword or "").strip().lower()
    if not project_id or not key:
        return
    if key == PROJECT_REFERENCE_KEYWORD:
        _sync_project_reference_document(project_id)
    elif key == GOVERNANCE_KEYWORD and project_id == GOVERNANCE_PROJECT_ID:
        _sync_governance_documents()


# ---------------------------------------------------------------------------
# PUT — Upload new document
# ---------------------------------------------------------------------------


def _handle_put(event: Dict, claims: Dict) -> Dict:
    """Create a new document."""
    try:
        body_raw = event.get("body") or "{}"
        if event.get("isBase64Encoded"):
            body_raw = base64.b64decode(body_raw).decode("utf-8")
        body = json.loads(body_raw)
    except (ValueError, TypeError):
        return _error(400, "Invalid JSON body.")

    # ENC-TSK-D36 / ENC-FTR-069: ID Boundary Rule (ENC-TSK-B99).
    # Document IDs are generated server-side — reject any client-supplied identifier
    # with a self-correcting envelope mirroring the tracker_mutation guard pattern.
    for forbidden_field in ("document_id", "item_id", "record_id"):
        if body.get(forbidden_field):
            return _error(
                400,
                (
                    f"Field '{forbidden_field}' must not be provided — "
                    "document IDs are generated server-side (ENC-TSK-B99 ID Boundary Rule)."
                ),
                code="ID_BOUNDARY_VIOLATION",
                offending_field=forbidden_field,
                offending_value=body.get(forbidden_field),
                record_id_schema={
                    "format": "DOC-{12_hex_upper}",
                    "example": "DOC-A1B2C3D4E5F6",
                    "generator": "server-assigned via uuid4().hex[:12].upper()",
                    "authority": "devops-document-api Lambda is the sole producer of document_id values.",
                },
                rule_citation={
                    "rule_id": "ENC-TSK-B99",
                    "text": (
                        "Never predict, compute, infer, or scan for the next available record ID "
                        "before submitting a create call. Submit only the minimum required "
                        "attributes. Read the server-assigned identifier from the success response."
                    ),
                },
                example_fix={
                    "tool": "documents.put",
                    "arguments": {
                        "project_id": "<project_id>",
                        "title": "<document title>",
                        "content": "<markdown body>",
                        "document_subtype": "doc",
                        "governance_hash": "<governance_hash>",
                    },
                    "note": (
                        "Omit document_id, item_id, and record_id entirely. "
                        "The server assigns the identifier and returns it in the "
                        "success response under the 'document_id' key."
                    ),
                },
                agents_md_section="agents.md §6 Tracker Operations — ID Boundary Rule",
                retryable=False,
            )

    # Required fields
    project_id = body.get("project_id", "").strip()
    title = body.get("title", "").strip()
    content = body.get("content", "")

    if not project_id:
        return _error(400, "Field 'project_id' is required.")
    if not title:
        return _error(400, "Field 'title' is required.")
    if content is None or not isinstance(content, str) or not content:
        return _error(400, "Field 'content' is required (document body).")
    if len(title) > MAX_TITLE_LENGTH:
        return _error(400, f"Title exceeds {MAX_TITLE_LENGTH} characters.")
    if len(content.encode("utf-8")) > MAX_CONTENT_SIZE:
        return _error(400, f"Content exceeds {MAX_CONTENT_SIZE} bytes.")

    # Validate project
    project_err = _validate_project_exists(project_id)
    if project_err:
        return _error(404, project_err)

    # Optional fields
    description = body.get("description", "").strip()[:MAX_DESCRIPTION_LENGTH]
    related_items = body.get("related_items", [])
    keywords = body.get("keywords", [])
    file_name = str(body.get("file_name", "")).strip()
    if file_name and not _is_allowed_file_name(file_name):
        return _error(
            400,
            f"file_name must end with one of: {', '.join(sorted(ALLOWED_FILE_EXTENSIONS))}",
        )

    if not isinstance(related_items, list):
        return _error(400, "Field 'related_items' must be an array of strings.")
    if not isinstance(keywords, list):
        return _error(400, "Field 'keywords' must be an array of strings.")
    related_items = [str(r).strip() for r in related_items[:MAX_RELATED_ITEMS] if str(r).strip()]
    keywords = [str(k).strip().lower() for k in keywords[:MAX_KEYWORDS] if str(k).strip()]

    # Document subtype (ENC-FTR-061 / ENC-FTR-077)
    if "document_subtype" not in body:
        return _error(
            400,
            "document_subtype is required. Use 'doc' for standard documents, "
            "'handoff' for dispatch/report-back, 'coe' for correction-of-errors, "
            "'wave' for coordination wave tracking, 'brd' for business requirements documents.",
        )
    document_subtype = str(body.get("document_subtype", "")).strip().lower()
    if not document_subtype:
        return _error(
            400,
            "document_subtype is required. Use 'doc' for standard documents, "
            "'handoff' for dispatch/report-back, 'coe' for correction-of-errors, "
            "'wave' for coordination wave tracking, 'idea' for architect-lifecycle "
            "ideas, 'brd' for business requirements documents, 'context-node' for "
            "compressed graph anchors, or 'skill' for portable skills.",
        )
    # ENC-FTR-078 AC-2: strict allow-list on writes. Legacy values remain readable
    # on GET but are rejected on PUT/PATCH. Pedagogical error redirects agents to
    # document_subtype='doc' + subtypepattern for emergent patterns.
    if document_subtype not in DOCUMENT_SUBTYPES:
        if document_subtype in DOCUMENT_SUBTYPES_LEGACY_READ_ONLY:
            return _error(
                400,
                (
                    f"document_subtype '{document_subtype}' is legacy-readable-only and "
                    f"cannot be used for new writes. Allowed values: "
                    f"{sorted(DOCUMENT_SUBTYPES)}. {_ENUM_REDIRECT_MSG}"
                ),
                code="document_subtype_not_in_enum",
                allowed_values=sorted(DOCUMENT_SUBTYPES),
                legacy_readable_only=sorted(DOCUMENT_SUBTYPES_LEGACY_READ_ONLY),
                subtypepattern_redirect=_ENUM_REDIRECT_MSG,
            )
        return _error(
            400,
            (
                f"Invalid document_subtype '{document_subtype}'. Must be one of: "
                f"{sorted(DOCUMENT_SUBTYPES)}. {_ENUM_REDIRECT_MSG}"
            ),
            code="document_subtype_not_in_enum",
            allowed_values=sorted(DOCUMENT_SUBTYPES),
            subtypepattern_redirect=_ENUM_REDIRECT_MSG,
        )

    # Compliance check (pass subtype for COE section warnings — ENC-FTR-077)
    compliance = _evaluate_markdown_compliance(content, document_subtype=document_subtype)
    if _WA:  # ENC-TSK-S26-0A / ENC-TSK-E73
        _WA["project_id"] = project_id
        _WA["extra"]["document_subtype"] = document_subtype
    if MIN_COMPLIANCE_SCORE > 0 and compliance["compliance_score"] < MIN_COMPLIANCE_SCORE:
        return _error(
            400,
            (
                f"Document compliance_score {compliance['compliance_score']} is below "
                f"minimum required score {MIN_COMPLIANCE_SCORE}."
            ),
            compliance_score=compliance["compliance_score"],
            compliance_warnings=compliance["compliance_warnings"],
        )

    # ENC-TSK-C10 / ENC-FTR-065: Document maturity state (GDMP pipeline)
    VALID_MATURITY_STATES = {"raw", "compliant", "contextualized", "mature"}
    document_maturity_state = str(body.get("document_maturity_state", "raw")).strip().lower()
    if document_maturity_state not in VALID_MATURITY_STATES:
        return _error(
            400,
            f"Invalid document_maturity_state '{document_maturity_state}'. "
            f"Must be one of: {', '.join(sorted(VALID_MATURITY_STATES))}",
        )

    # --- ENC-FTR-078 AC-16: subtypepattern validation (doc-subtype only) ---
    # Valid only when document_subtype='doc'; on any other subtype presence is an error.
    # Canonicalize (trim + lowercase), then validate against ^[a-z-]+$.
    subtypepattern_raw = body.get("subtypepattern")
    subtypepattern_canonical: Optional[str] = None
    if subtypepattern_raw is not None and subtypepattern_raw != "":
        if document_subtype != "doc":
            return _error(
                400,
                (
                    f"Field 'subtypepattern' is valid only when document_subtype='doc'. "
                    f"Received document_subtype='{document_subtype}'."
                ),
                code="subtypepattern_wrong_subtype",
                document_subtype=document_subtype,
                dictionary_entity="document.doc",
            )
        canonical = _canonicalize_subtypepattern(subtypepattern_raw)
        if canonical is None or not SUBTYPEPATTERN_REGEX.match(canonical):
            return _error(
                400,
                (
                    f"Field 'subtypepattern' has invalid format. Canonical form must match "
                    f"^[a-z-]+$ (lowercase alpha and dashes only, no digits, underscores, "
                    f"spaces, or punctuation). Received: {subtypepattern_raw!r}"
                    + (f" -> canonicalized to {canonical!r}" if canonical is not None else "")
                ),
                code="subtypepattern_invalid_format",
                invalid_value=subtypepattern_raw,
                canonical_attempt=canonical,
                dictionary_entity="document.doc",
            )
        # ENC-FTR-152 AC-4: a graduated pattern has exactly one write path.
        if canonical in GRADUATED_SUBTYPEPATTERNS:
            return _subtypepattern_graduated_error(canonical)
        subtypepattern_canonical = canonical

    # --- ENC-FTR-078 AC-15 / ENC-FTR-152 AC-3: title colon-prefix rejection (doc, brd) ---
    title_prefix_error = _title_colon_prefix_error(title, document_subtype, in_patch=False)
    if title_prefix_error:
        return title_prefix_error

    # --- Semantic handoff-detection guard (ENC-FTR-077) ---
    # When subtype is 'doc', check for handoff-like patterns in title/content.
    if document_subtype == "doc":
        confirm_subtype = body.get("confirm_subtype")
        if not confirm_subtype:
            handoff_detected = False
            for pattern in HANDOFF_TITLE_PATTERNS:
                if re.search(pattern, title):
                    handoff_detected = True
                    break
            if not handoff_detected:
                for pattern in HANDOFF_CONTENT_PATTERNS:
                    if re.search(pattern, content):
                        handoff_detected = True
                        break
            if handoff_detected:
                return _error(
                    400,
                    "Document title/structure suggests this should use document_subtype='handoff'. "
                    "If 'doc' is intentionally correct, retry with confirm_subtype=true.",
                )

    # --- Handoff-specific fields (ENC-FTR-061) ---
    handoff_fields: Dict[str, Any] = {}
    if document_subtype == "handoff":
        source_record_id = str(body.get("source_record_id", "")).strip()
        if not source_record_id:
            return _error(
                400,
                "Field 'source_record_id' is required when document_subtype is 'handoff'.",
                required_fields=["source_record_id"],
                optional_fields=[
                    "prerequisite_state",
                    "verification_criteria",
                    "action_checklist",
                    "expires_at",
                ],
                dictionary_entity="document.handoff",
                document_subtype="handoff",
                example_fix={
                    "tool": "documents.put",
                    "arguments": {
                        "project_id": "<project_id>",
                        "title": "HANDOFF \u2014 <brief description>",
                        "content": "<full markdown body>",
                        "document_subtype": "handoff",
                        "source_record_id": "<ENC-TSK-XXX or similar>",
                        "prerequisite_state": "<state required before executor begins>",
                        "verification_criteria": "<how to verify success>",
                        "action_checklist": ["step 1", "step 2"],
                        "governance_hash": "<governance_hash>",
                    },
                },
            )
        handoff_fields["source_record_id"] = source_record_id
        handoff_fields["handoff_status"] = "pending"
        handoff_fields["prerequisite_state"] = str(body.get("prerequisite_state", "")).strip()
        handoff_fields["verification_criteria"] = str(body.get("verification_criteria", "")).strip()
        # action_checklist: array of checklist items
        action_checklist = body.get("action_checklist", [])
        if not isinstance(action_checklist, list):
            return _error(400, "Field 'action_checklist' must be an array of strings.")
        handoff_fields["action_checklist"] = [str(a).strip() for a in action_checklist if str(a).strip()]
        # optional expiry
        expires_at = str(body.get("expires_at", "")).strip()
        if expires_at:
            handoff_fields["expires_at"] = expires_at

    # --- COE-specific validation (ENC-FTR-077) ---
    coe_fields: Dict[str, Any] = {}
    if document_subtype == "coe":
        source_incident_id = str(body.get("source_incident_id", "")).strip()
        if not source_incident_id:
            return _error(
                400,
                "Field 'source_incident_id' is required when document_subtype is 'coe'.",
                required_fields=["source_incident_id"],
                edge_density_requirements={
                    "feature": "at least 1 ENC-FTR-* in related_items",
                    "lesson": "at least 1 ENC-LSN-* in related_items",
                    "issue": "at least 1 ENC-ISS-* in related_items",
                },
                dictionary_entity="document.coe",
                document_subtype="coe",
                example_fix={
                    "tool": "documents.put",
                    "arguments": {
                        "project_id": "<project_id>",
                        "title": "COE \u2014 <brief incident summary>",
                        "content": "<full COE markdown>",
                        "document_subtype": "coe",
                        "source_incident_id": "<ENC-ISS-XXX>",
                        "related_items": ["ENC-FTR-XXX", "ENC-LSN-XXX", "ENC-ISS-XXX"],
                        "governance_hash": "<governance_hash>",
                    },
                },
            )
        coe_fields["source_incident_id"] = source_incident_id
        coe_fields["coe_status"] = "drafting"
        # Edge density validation: require at least 1 FTR, 1 LSN, 1 ISS in related_items
        missing_edges = []
        has_ftr = any("-FTR-" in item for item in related_items)
        has_lsn = any("-LSN-" in item for item in related_items)
        has_iss = any("-ISS-" in item for item in related_items)
        if not has_ftr:
            missing_edges.append("feature (*-FTR-*)")
        if not has_lsn:
            missing_edges.append("lesson (*-LSN-*)")
        if not has_iss:
            missing_edges.append("issue (*-ISS-*)")
        if missing_edges:
            return _error(
                400,
                "COE requires minimum edge density: related_items must include "
                ">= 1 feature (*-FTR-*), >= 1 lesson (*-LSN-*), >= 1 issue (*-ISS-*). "
                f"Missing: {', '.join(missing_edges)}",
            )

    # --- Wave-specific validation (ENC-FTR-077) ---
    wave_fields: Dict[str, Any] = {}
    if document_subtype == "wave":
        plan_anchor_id = str(body.get("plan_anchor_id", "")).strip()
        if not plan_anchor_id or "-PLN-" not in plan_anchor_id:
            return _error(
                400,
                "Field 'plan_anchor_id' is required when document_subtype is 'wave' "
                "and must contain '-PLN-' (e.g. ENC-PLN-029).",
                required_fields=["plan_anchor_id"],
                format_constraint="plan_anchor_id must contain '-PLN-' substring",
                dictionary_entity="document.wave",
                document_subtype="wave",
                example_fix={
                    "tool": "documents.put",
                    "arguments": {
                        "project_id": "<project_id>",
                        "title": "WAVE \u2014 <brief description>",
                        "content": "<wave tracking content>",
                        "document_subtype": "wave",
                        "plan_anchor_id": "ENC-PLN-XXX",
                        "governance_hash": "<governance_hash>",
                    },
                },
            )
        wave_fields["plan_anchor_id"] = plan_anchor_id
        wave_fields["wave_status"] = "active"

    # --- ENC-FTR-078 idea subtype (AC-4): no additional required fields in Phase 1 ---
    # idea docs pass through standard validation. The architect skill's workflow
    # supplies structure; closing the silent-failure mode is the primary AC here.
    idea_fields: Dict[str, Any] = {}
    if document_subtype == "idea":
        # Phase 1: no additional required fields. Placeholder for future idea-specific
        # lifecycle fields (exploration_stage, concept_author) if introduced in a
        # follow-on ENC-FTR.
        pass

    # --- ENC-FTR-078 context-node subtype (AC-5, AC-7) ---
    context_node_fields: Dict[str, Any] = {}
    if document_subtype == "context-node":
        readable_body_length = _measure_context_node_readable_body(content)
        if readable_body_length > CAP_CONTEXT_NODE:
            return _error(
                400,
                (
                    f"context-node readable body length {readable_body_length} exceeds "
                    f"CAP_CONTEXT_NODE = {CAP_CONTEXT_NODE} characters. Reduce body "
                    f"length or split into multiple context-nodes."
                ),
                code="context_node_cap_exceeded",
                measured=readable_body_length,
                cap=CAP_CONTEXT_NODE,
                dictionary_entity="document.context-node",
                derivation_doc="DOC-B5F1BC281F02",
            )
        if len(related_items) < N_MIN_CONTEXT_NODE:
            return _error(
                400,
                (
                    f"context-node requires at least {N_MIN_CONTEXT_NODE} related_items "
                    f"for edge density. Received {len(related_items)}."
                ),
                code="context_node_edge_density_insufficient",
                measured=len(related_items),
                min=N_MIN_CONTEXT_NODE,
                dictionary_entity="document.context-node",
            )
        context_node_fields["readable_body_length"] = readable_body_length

    # --- ENC-FTR-078 skill subtype (AC-8..14) ---
    skill_fields: Dict[str, Any] = {}
    if document_subtype == "skill":
        # Required: full_description (non-empty, len <= CAP_SKILL_FULL_DESC)
        full_description = body.get("full_description")
        if not isinstance(full_description, str) or not full_description.strip():
            return _error(
                400,
                "Field 'full_description' is required and must be a non-empty string when document_subtype='skill'.",
                code="skill_full_description_missing",
                dictionary_entity="document.skill",
                required_fields=[
                    "full_description",
                    "claude_description",
                    "agentskills_manifest",
                    "agentskills_spec_version",
                ],
            )
        if len(full_description) > CAP_SKILL_FULL_DESC:
            return _error(
                400,
                (
                    f"skill full_description length {len(full_description)} exceeds "
                    f"CAP_SKILL_FULL_DESC = {CAP_SKILL_FULL_DESC} characters."
                ),
                code="skill_full_description_invalid",
                measured=len(full_description),
                cap=CAP_SKILL_FULL_DESC,
                dictionary_entity="document.skill",
                derivation_doc="DOC-75425CD9786D",
            )

        # Required: claude_description (non-empty, len <= CAP_SKILL_CLAUDE_DESC)
        claude_description = body.get("claude_description")
        if not isinstance(claude_description, str) or not claude_description.strip():
            return _error(
                400,
                "Field 'claude_description' is required and must be a non-empty string when document_subtype='skill'.",
                code="skill_claude_description_missing",
                dictionary_entity="document.skill",
                spec_reference="Claude SKILL.md external spec: description field must be <=1024 chars",
            )
        if len(claude_description) > CAP_SKILL_CLAUDE_DESC:
            return _error(
                400,
                (
                    f"skill claude_description length {len(claude_description)} exceeds "
                    f"Claude SKILL.md hard ceiling of {CAP_SKILL_CLAUDE_DESC} characters."
                ),
                code="skill_claude_description_too_long",
                measured=len(claude_description),
                cap=CAP_SKILL_CLAUDE_DESC,
                dictionary_entity="document.skill",
                spec_reference="Claude SKILL.md external spec",
            )

        # Required: agentskills_manifest (JSON object)
        agentskills_manifest = body.get("agentskills_manifest")
        if agentskills_manifest is None:
            return _error(
                400,
                "Field 'agentskills_manifest' is required when document_subtype='skill'.",
                code="skill_agentskills_manifest_missing",
                dictionary_entity="document.skill",
                spec_reference=f"agentskills.io/home spec v{AGENTSKILLS_SPEC_VERSION_DEFAULT}",
            )

        # Required: agentskills_spec_version (non-empty string)
        agentskills_spec_version = body.get("agentskills_spec_version")
        if not isinstance(agentskills_spec_version, str) or not agentskills_spec_version.strip():
            return _error(
                400,
                "Field 'agentskills_spec_version' is required and must be a non-empty string when document_subtype='skill'.",
                code="skill_agentskills_spec_version_missing",
                dictionary_entity="document.skill",
                pinned_default=AGENTSKILLS_SPEC_VERSION_DEFAULT,
            )

        # Validate manifest conformance at pinned spec version
        manifest_err = _validate_agentskills_manifest(agentskills_manifest, agentskills_spec_version.strip())
        if manifest_err is not None:
            return _error(
                400,
                manifest_err["message"],
                code=manifest_err["code"],
                validator_output=manifest_err["details"],
                dictionary_entity="document.skill",
            )

        # Optional: runtime_variants (JSON object, any keys permitted)
        runtime_variants = body.get("runtime_variants")
        if runtime_variants is None:
            runtime_variants = {}
        if not isinstance(runtime_variants, dict):
            return _error(
                400,
                "Field 'runtime_variants' must be a JSON object when present (empty {} is valid).",
                code="skill_runtime_variants_invalid",
                measured_type=type(runtime_variants).__name__,
                dictionary_entity="document.skill",
            )

        # Edge density: len(related_items) >= N_MIN_SKILL (soft: 2)
        if len(related_items) < N_MIN_SKILL:
            return _error(
                400,
                (
                    f"skill requires at least {N_MIN_SKILL} related_items for edge density. "
                    f"Received {len(related_items)}."
                ),
                code="skill_edge_density_insufficient",
                measured=len(related_items),
                min=N_MIN_SKILL,
                dictionary_entity="document.skill",
            )

        skill_fields["full_description"] = full_description
        skill_fields["claude_description"] = claude_description
        skill_fields["agentskills_manifest"] = agentskills_manifest
        skill_fields["agentskills_spec_version"] = agentskills_spec_version.strip()
        skill_fields["runtime_variants"] = runtime_variants

    # ENC-TSK-S28-0D: a live idempotency marker returns the stored receipt byte-identical,
    # before any S3 write and without a second transaction.
    _s28_key_val = _s28_idem_key(body)
    if _s28_key_val:
        _s28_stored = _s28_idem_lookup(DOCUMENTS_TABLE, project_id, _s28_key_val)
        if _s28_stored is not None:
            return _s28_replay_response(_s28_stored)

    # Generate document ID
    document_id = f"DOC-{uuid.uuid4().hex[:12].upper()}"
    now = _now_z()
    created_by = claims.get("email") or claims.get("sub", "unknown")

    # Upload to S3 — ENC-TSK-P72 AC-4: version=1 also stores the
    # versions/{document_id}/1.md snapshot for this create.
    try:
        s3_key, content_hash, size_bytes = _upload_content(project_id, document_id, content, version=1)
    except Exception as exc:
        logger.error("S3 upload failed: %s", exc)
        return _error(500, "Failed to store document content.")

    # ENC-TSK-P69 / AC-4: persist the outline on every write so digest reads
    # are served from the item alone.
    outline_entries = outline_mod.compute_outline(content)

    # Write metadata to DynamoDB
    ddb = _get_ddb()
    item = {
        "document_id": {"S": document_id},
        "project_id": {"S": project_id},
        "title": {"S": title},
        "description": {"S": description},
        "document_subtype": {"S": document_subtype},
        "file_name": {"S": file_name or f"{document_id}.md"},
        "s3_bucket": {"S": S3_BUCKET},
        "s3_key": {"S": s3_key},
        "content_type": {"S": "text/markdown"},
        "content_hash": {"S": content_hash},
        "size_bytes": {"N": str(size_bytes)},
        "outline": {"S": json.dumps(outline_entries)},
        "related_items": _serialize_list(related_items),
        "keywords": _serialize_list(keywords),
        "created_by": {"S": created_by},
        "created_at": {"S": now},
        "updated_at": {"S": now},
        "status": {"S": "active"},
        "version": {"N": "1"},
        "compliance_score": {"N": str(compliance["compliance_score"])},
        "compliance_warnings": _serialize_list(compliance["compliance_warnings"]),
        "compliance_checked_at": {"S": now},
        "document_maturity_state": {"S": document_maturity_state},
        # ENC-PLN-014 / ENC-FTR-065: stamp record_type so graph_sync can route
        # document mutations through _process_record / _reconcile_edges and
        # project Document nodes to Neo4j.
        "record_type": {"S": "document"},
    }

    # ENC-TSK-P72 AC-1: 'put' is the first history_event for a document — part
    # of this SAME put_item call, not a follow-up write, so an event can never
    # exist without its body (there is no prior body for a create: before_hash
    # / before_version are null/0).
    _p72_event_id = sections_mod.generate_ulid()
    _p72_history_event = _section_history_event(
        event_id=_p72_event_id, ts=now, actor=created_by,
        surface=_derive_write_surface(event, claims), op="put", anchor=None,
        before_hash=None, after_hash=content_hash,
        before_version=0, after_version=1,
        patch_bytes=None, document_bytes=size_bytes,
        caused_by=body.get("caused_by"), idempotency_key=body.get("idempotency_key"),
    )
    item["history"] = {"L": [_ddb_value_from_python(_p72_history_event)]}
    # AC-7: stamp version_seq/feed_scope on the same item write (create has no
    # separate UpdateItem to piggyback on — these just land in the put_item).
    try:
        _p72_seq = _allocate_document_version_seq()
        item["version_seq"] = {"N": str(_p72_seq)}
        if _WA:
            _WA["version_seq"] = _p72_seq  # ENC-TSK-S26-0A
        item["feed_scope"] = {"S": FEED_SCOPE}
    except Exception as exc:  # noqa: BLE001
        logger.warning("[ENC-TSK-P72] version_seq allocation failed on create (non-fatal): %s", exc)

    # ENC-TSK-C08 / ENC-FTR-064 / ENC-FTR-065: provenance fields used by the
    # Handoff Consolidation Engine and GDMP. All optional and additive:
    #   informed_by         -> GDMP ancestral context (INFORMED_BY edges)
    #   consolidated_from   -> HCE source handoffs (CONSOLIDATED_FROM edges)
    #   proposed_by         -> HCE proposer record (PROPOSED_BY edge)
    #   fsrs_initial_stability -> FSRS-6 S_0 derived from recurrence (AC-5)
    # graph_sync projects the edge fields; the Document API only persists them.
    _provenance = _extract_provenance_fields(body)
    if _provenance.get("error"):
        return _error(400, _provenance["error"])
    item.update(_provenance["item_fields"])

    # Add handoff-specific fields to DynamoDB item
    if handoff_fields:
        item["source_record_id"] = {"S": handoff_fields["source_record_id"]}
        item["handoff_status"] = {"S": handoff_fields["handoff_status"]}
        item["created_by_session"] = {"S": claims.get("sub", "unknown")}
        if handoff_fields.get("prerequisite_state"):
            item["prerequisite_state"] = {"S": handoff_fields["prerequisite_state"]}
        if handoff_fields.get("verification_criteria"):
            item["verification_criteria"] = {"S": handoff_fields["verification_criteria"]}
        if handoff_fields.get("action_checklist"):
            item["action_checklist"] = _serialize_list(handoff_fields["action_checklist"])
        if handoff_fields.get("expires_at"):
            item["expires_at"] = {"S": handoff_fields["expires_at"]}

    # Add COE-specific fields to DynamoDB item (ENC-FTR-077)
    if coe_fields:
        item["source_incident_id"] = {"S": coe_fields["source_incident_id"]}
        item["coe_status"] = {"S": coe_fields["coe_status"]}

    # Add wave-specific fields to DynamoDB item (ENC-FTR-077)
    if wave_fields:
        item["plan_anchor_id"] = {"S": wave_fields["plan_anchor_id"]}
        item["wave_status"] = {"S": wave_fields["wave_status"]}

    # ENC-FTR-078: persist context-node readable_body_length audit field
    if context_node_fields:
        item["readable_body_length"] = {"N": str(context_node_fields["readable_body_length"])}

    # ENC-FTR-078: persist skill-specific fields
    if skill_fields:
        item["full_description"] = {"S": skill_fields["full_description"]}
        item["claude_description"] = {"S": skill_fields["claude_description"]}
        item["agentskills_manifest"] = {"S": json.dumps(skill_fields["agentskills_manifest"])}
        item["agentskills_spec_version"] = {"S": skill_fields["agentskills_spec_version"]}
        item["runtime_variants"] = {"S": json.dumps(skill_fields["runtime_variants"])}

    # ENC-FTR-078: persist subtypepattern (canonical) on doc subtype when present
    if document_subtype == "doc" and subtypepattern_canonical:
        item["subtypepattern"] = {"S": subtypepattern_canonical}

    if _WA.get("correlation_id"):  # ENC-TSK-S26-0A
        item["correlation_id"] = {"S": _WA["correlation_id"]}
    if _WA.get("write_tool"):  # governed_lag_ms `tool` dimension source
        item["write_tool"] = {"S": _WA["write_tool"]}
    # ENC-TSK-S28-0E: ack basis + projection marker (graph_sync flips it to "projected")
    item["t_ack"] = {"N": str(_wa_ack_now())}
    item["projection_status"] = {"S": "pending"}
    item["write_kind"] = {"S": "governed"}  # ENC-TSK-S47-0B
    # ENC-TSK-S28-0D: documents item + audit item (+ idempotency marker) in ONE TransactWriteItems.
    # The S3 body is already written (unchanged order); any failure here deletes it as before.
    _s28_receipt_dict: Dict[str, Any] = {
        "success": True,
        "document_id": document_id,
        "s3_location": f"s3://{S3_BUCKET}/{s3_key}",
        "content_hash": content_hash,
        "size_bytes": size_bytes,
        "created_at": now,
        "compliance_score": compliance["compliance_score"],
        "compliance_warnings": compliance["compliance_warnings"],
    }
    _s28_receipt = json.dumps(_s28_receipt_dict)
    _s28_rhash = _s28_receipt_hash(_s28_receipt)
    _s28_ops: List[Dict] = [
        {"Put": {"TableName": DOCUMENTS_TABLE, "Item": item}},
        _s28_audit_put(DOCUMENTS_TABLE, "create", project_id, document_id, 201, _s28_rhash, str(created_by)),
    ]
    if _s28_key_val:
        _s28_ops.append(_s28_marker_put(
            DOCUMENTS_TABLE, project_id, _s28_key_val, document_id, "create", 201, _s28_receipt, _s28_rhash))
    _s28_replay: Optional[str] = None
    try:
        _wf_before_commit()
        _s28_commit(DOCUMENTS_TABLE, _s28_ops)
    except Exception as exc:
        logger.error("DynamoDB atomic put commit failed: %s", exc)
        _codes = _s28_txn_codes(exc)
        if _s28_key_val and _codes and len(_codes) >= len(_s28_ops) and _codes[len(_s28_ops) - 1] == "ConditionalCheckFailed":
            _s28_replay = _s28_idem_lookup(DOCUMENTS_TABLE, project_id, _s28_key_val)
        # Attempt to clean up S3
        try:
            _content_store().delete_object(s3_key)
        except Exception:
            pass
        if _s28_replay is not None:
            return _s28_replay_response(_s28_replay)
        return _error(500, "Failed to save document metadata.")

    # ENC-TSK-L07 (B65 AC-5/AC-7): mirror related_items onto each target's related_document_ids.
    try:
        _mirror_related_items_to_tracker(project_id, document_id, [], related_items)
    except Exception as exc:  # noqa: BLE001
        logger.warning("[ENC-TSK-L07] related_items mirror on create failed (non-fatal): %s", exc)

    logger.info("document created: %s project=%s size=%d", document_id, project_id, size_bytes)
    return _response(201, _s28_receipt_dict)


# ---------------------------------------------------------------------------
# GET — Retrieve document (by ID or list by project)
# ---------------------------------------------------------------------------


def _handle_get(
    event: Dict, claims: Dict, document_id: Optional[str], is_manifest: bool = False,
    is_history: bool = False, is_diff: bool = False,
) -> Dict:
    """Retrieve a single document or list documents."""
    qs = event.get("queryStringParameters") or {}

    if document_id and document_id != "search":
        # ENC-TSK-P72 AC-5 / ENC-TSK-P91 route: GET /documents/{id}/history
        # and GET /documents/{id}/diff — checked before digest/manifest so
        # neither path segment is mistaken for a document read.
        if is_history:
            return _handle_document_history(document_id, qs)
        if is_diff:
            return _handle_document_diff(document_id, qs)
        # ENC-TSK-P69 / AC-1: GET /documents/{id}?digest_only=true and
        # GET /documents/{id}/manifest are two routes into one handler.
        digest_only = is_manifest or str(qs.get("digest_only", "")).strip().lower() in (
            "true", "1", "yes",
        )
        if digest_only:
            return _get_document_digest(document_id, event)
        return _get_single(document_id, qs)
    elif document_id == "search":
        return _handle_search(qs)
    elif "project" in qs:
        return _list_by_project(qs)
    else:
        return _error(400, "Provide a document ID or ?project= query parameter.")


def _get_single(document_id: str, qs: Dict) -> Dict:
    """Get a single document by ID, optionally including content."""
    ddb = _get_ddb()
    try:
        resp = ddb.get_item(
            TableName=DOCUMENTS_TABLE,
            Key={"document_id": {"S": document_id}},
            ConsistentRead=True,
        )
    except Exception as exc:
        logger.error("get_item failed: %s", exc)
        return _error(500, "Database read failed.")

    item = resp.get("Item")
    if not item:
        return _error(404, f"Document not found: {document_id}")

    doc = _deserialize_item(item)

    # ENC-TSK-P72 AC-6: documents.get?at_version=&at_event= reconstruction.
    at_version_raw = qs.get("at_version")
    at_event_raw = qs.get("at_event")
    if at_version_raw is not None or at_event_raw is not None:
        return _get_document_at_version(document_id, doc, item, at_version_raw, at_event_raw)

    include_content = qs.get("include_content", "true").lower() == "true"

    if include_content:
        content = _get_content(
            doc.get("project_id", ""),
            document_id,
            stored_s3_key=doc.get("s3_key"),
            stored_s3_bucket=doc.get("s3_bucket"),
        )
        if content is not None:
            doc["content"] = content

    # Backward-compatible payload:
    # - `document` wrapper supports API clients expecting structured envelope.
    # - top-level document fields support legacy/mobile clients reading raw doc.
    payload = {"success": True, "document": doc, **doc}
    return _response(200, payload)


# ---------------------------------------------------------------------------
# Digest / manifest — content-free projection (ENC-TSK-P69, FR-B1-1..8)
# ---------------------------------------------------------------------------


def _resolve_outline(doc: Dict[str, Any], document_id: str) -> List[Dict[str, Any]]:
    """Return the document's outline entries.

    AC-4: served from the persisted `outline` item attribute when present.
    When absent (a pre-existing item written before this feature), the body
    is fetched from S3 and the outline is computed on the fly — this is a
    READ path and must never write the computed outline back to the item.
    """
    raw = doc.get("outline")
    if raw is not None:
        try:
            parsed = json.loads(raw) if isinstance(raw, str) else raw
            if isinstance(parsed, list):
                return parsed
        except (json.JSONDecodeError, TypeError):
            logger.warning("outline attribute on %s is not valid JSON; recomputing from S3", document_id)

    content = _get_content(
        doc.get("project_id", ""),
        document_id,
        stored_s3_key=doc.get("s3_key"),
        stored_s3_bucket=doc.get("s3_bucket"),
    )
    if content is None:
        return []
    return outline_mod.compute_outline(content)


def _digest_projection(doc: Dict[str, Any], outline_entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Build the digest projection shape shared by digest_only GET and GET .../manifest (AC-1).

    Omits `content` entirely — this projection is the content-free surface.
    """
    return {
        "document_id": doc.get("document_id"),
        "project_id": doc.get("project_id"),
        "title": doc.get("title"),
        "document_subtype": doc.get("document_subtype"),
        "subtypepattern": doc.get("subtypepattern"),
        "version": doc.get("version"),
        "content_hash": doc.get("content_hash"),
        "size_bytes": doc.get("size_bytes"),
        "updated_at": doc.get("updated_at"),
        "history_count": doc.get("history_count", 0),
        "outline": outline_entries,
    }


def _get_document_digest(document_id: str, event: Optional[Dict] = None) -> Dict:
    """Shared handler for GET /documents/{id}?digest_only=true and GET /documents/{id}/manifest.

    AC-1: both routes resolve to this one function and return the same
    content-free projection.
    AC-3: sets the `ETag` response header to the double-quoted content_hash;
    an `If-None-Match` request for the current hash gets HTTP 304 with an
    empty body.
    AC-4: never mutates the item — see `_resolve_outline`.
    """
    ddb = _get_ddb()
    try:
        resp = ddb.get_item(
            TableName=DOCUMENTS_TABLE,
            Key={"document_id": {"S": document_id}},
            ConsistentRead=True,
        )
    except Exception as exc:
        logger.error("get_item failed: %s", exc)
        return _error(500, "Database read failed.")

    item = resp.get("Item")
    if not item:
        return _error(404, f"Document not found: {document_id}")

    doc = _deserialize_item(item)
    content_hash = str(doc.get("content_hash") or "")
    etag = f'"{content_hash}"'

    if_none_match = _extract_if_none_match(event)
    if if_none_match is not None and content_hash and if_none_match == content_hash:
        return {
            "statusCode": 304,
            "headers": {
                **_cors_headers(),
                "ETag": etag,
                "Cache-Control": "no-cache, no-store, must-revalidate",
            },
            "body": "",
        }

    outline_entries = _resolve_outline(doc, document_id)
    projection = _digest_projection(doc, outline_entries)

    resp_obj = _response(200, {"success": True, **projection})
    resp_obj["headers"]["ETag"] = etag
    return resp_obj


# ENC-TSK-L93: body fields stripped from list responses when include_content=false.
_LIST_BODY_FIELDS = frozenset({
    "full_description", "claude_description", "content",
    "agentskills_manifest", "agentskills_spec_version", "runtime_variants",
})


def _parse_include_content(qs: Dict) -> bool:
    """Parse list/get include_content; accepts content=false alias (ENC-TSK-L93)."""
    if "include_content" in qs:
        return str(qs.get("include_content", "true")).strip().lower() in ("true", "1", "yes")
    if "content" in qs:
        val = str(qs.get("content", "true")).strip().lower()
        return val not in ("false", "0", "no")
    return True


def _parse_json_field(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (json.JSONDecodeError, TypeError):
            return value
    return value


def _skill_list_version(doc: Dict[str, Any]) -> str:
    manifest = _parse_json_field(doc.get("agentskills_manifest"))
    if isinstance(manifest, dict):
        ver = manifest.get("version")
        if ver:
            return str(ver)
    ver = doc.get("version")
    return str(ver) if ver else ""


def _skill_runtime_hint(doc: Dict[str, Any]) -> str:
    variants = _parse_json_field(doc.get("runtime_variants"))
    if isinstance(variants, dict) and variants:
        return ",".join(sorted(str(k) for k in variants.keys()))
    return "claude,agentskills"


def _project_list_document(doc: Dict[str, Any], include_content: bool) -> Dict[str, Any]:
    """Apply list projection. Default (include_content=true) returns full metadata unchanged."""
    if include_content:
        return doc
    subtype = str(doc.get("document_subtype") or "general").lower()
    if subtype == "skill":
        return {
            "document_id": doc.get("document_id"),
            "title": doc.get("title"),
            "description": doc.get("description"),
            "version": _skill_list_version(doc),
            "updated_at": doc.get("updated_at"),
            "runtime_hint": _skill_runtime_hint(doc),
            "document_subtype": "skill",
        }
    return {k: v for k, v in doc.items() if k not in _LIST_BODY_FIELDS}


def _list_by_project(qs: Dict) -> Dict:
    """List documents for a project using strongly consistent table scan.

    Avoids GSI propagation lag hiding freshly created/updated documents.
    """
    project_id = qs.get("project", "").strip()
    if not project_id:
        return _error(400, "Query parameter 'project' is required.")

    ddb = _get_ddb()
    params: Dict[str, Any] = {
        "TableName": DOCUMENTS_TABLE,
        "ConsistentRead": True,
        "FilterExpression": "project_id = :pid",
        "ExpressionAttributeValues": {":pid": {"S": project_id}},
    }
    items: List[Dict[str, Any]] = []
    try:
        while True:
            resp = ddb.scan(**params)
            items.extend(resp.get("Items", []))
            last_key = resp.get("LastEvaluatedKey")
            if not isinstance(last_key, dict) or not last_key:
                break
            params["ExclusiveStartKey"] = last_key
    except Exception as exc:
        logger.error("scan failed: %s", exc)
        return _error(500, "Database query failed.")

    docs = [_deserialize_item(item) for item in items]

    # document_subtype filter (ENC-FTR-061)
    subtype_filter = qs.get("document_subtype", "").strip().lower()
    if subtype_filter:
        docs = [d for d in docs if d.get("document_subtype", "general") == subtype_filter]

    # ENC-TSK-C10 / ENC-FTR-065: maturity_state filter
    maturity_filter = qs.get("maturity_state", "").strip().lower()
    if maturity_filter:
        docs = [d for d in docs if d.get("document_maturity_state", "") == maturity_filter]

    # ENC-TSK-J46 / ENC-FTR-096 Ph2: handoff_status filter (also covers the
    # lesson-candidate curation-state field, which reuses this attribute).
    handoff_status_filter = qs.get("handoff_status", "").strip().lower()
    if handoff_status_filter:
        docs = [d for d in docs if d.get("handoff_status", "") == handoff_status_filter]

    # ENC-TSK-J46: candidate curation lists sort oldest-drafted-first so the
    # queue is worked in draft order; every other list keeps the existing
    # most-recently-updated-first ordering.
    if qs.get("sort", "").strip().lower() == "created_at":
        docs.sort(key=lambda d: d.get("created_at", "") or "")
    else:
        docs.sort(key=lambda d: d.get("updated_at", "") or "", reverse=True)
    include_content = _parse_include_content(qs)
    docs = [_project_list_document(d, include_content) for d in docs]
    sliced = docs[:PAGE_SIZE]
    return _response(
        200,
        {"success": True, "documents": sliced, "count": len(sliced), "total_matches": len(docs)},
    )


# ---------------------------------------------------------------------------
# PATCH — Edit document
# ---------------------------------------------------------------------------


def _handle_patch(event: Dict, claims: Dict, document_id: str) -> Dict:
    """Update document content and/or metadata."""
    if not document_id:
        return _error(400, "Document ID is required in path.")

    try:
        body_raw = event.get("body") or "{}"
        if event.get("isBase64Encoded"):
            body_raw = base64.b64decode(body_raw).decode("utf-8")
        body = json.loads(body_raw)
    except (ValueError, TypeError):
        return _error(400, "Invalid JSON body.")

    # ENC-TSK-P72 AC-1: which write path this PATCH is, purely from body-key
    # presence (content/append_content are already validated as mutually
    # exclusive below) — used to label the history_event `op` at every
    # accepted/rejected return site in this handler. Dictionary enum:
    # document.history_event.op includes "patch" (content field), "append_content",
    # and "metadata" (neither — a metadata-only patch).
    _p72_patch_op = "patch" if "content" in body else ("append_content" if "append_content" in body else "metadata")

    # Fetch current record
    ddb = _get_ddb()
    try:
        resp = ddb.get_item(
            TableName=DOCUMENTS_TABLE,
            Key={"document_id": {"S": document_id}},
            ConsistentRead=True,
        )
    except Exception as exc:
        logger.error("get_item failed: %s", exc)
        return _error(500, "Database read failed.")

    existing = resp.get("Item")
    if not existing:
        return _error(404, f"Document not found: {document_id}")

    current_version = int(existing.get("version", {}).get("N", "0"))
    project_id = existing.get("project_id", {}).get("S", "")
    if _WA:
        _WA["project_id"] = project_id  # ENC-TSK-S26-0A
    # ENC-TSK-S28-0D: a live idempotency marker returns the stored receipt byte-identical.
    _s28_key_val = _s28_idem_key(body)
    if _s28_key_val:
        _s28_stored = _s28_idem_lookup(DOCUMENTS_TABLE, project_id, _s28_key_val)
        if _s28_stored is not None:
            return _s28_replay_response(_s28_stored)
    now = _now_z()

    # ENC-TSK-L47 / ENC-TSK-P70: If-Match / HTTP 409|412 per-record precondition
    # contract. Own lightweight counter (version), decoupled from ENC-TSK-L27's
    # version_seq. Absent precondition preserves today's unconditional-PATCH
    # behavior (backward compatible) — AC-4. ENC-TSK-P70 (FR-B1-9..12) extends the
    # L47 header-only version form with a content-hash form (64-hex sha256) taken
    # from either the If-Match header or the body field `if_match` (AC-1).
    precondition_raw = _extract_precondition(event, body)
    precondition_kind: Optional[str] = None  # 'hash' | 'version' | None (absent)
    precondition_absent = precondition_raw is None
    current_content_hash = str(existing.get("content_hash", {}).get("S", ""))
    if precondition_raw is not None:
        precondition_kind = _classify_precondition(precondition_raw)
        if precondition_kind is None:
            return _error(
                400,
                (
                    f"Malformed precondition '{precondition_raw}': must be a 64-hex "
                    "sha256 content hash (^[0-9a-f]{64}$) or a decimal version "
                    "counter (^[0-9]+$)."
                ),
                code="PRECONDITION_MALFORMED",
                document_id=document_id,
                received=precondition_raw,
            )
        if precondition_kind == "version" and precondition_raw != str(current_version):
            _append_rejected_event(
                document_id=document_id, project_id=project_id,
                existing_history_attr=existing.get("history", {}).get("L", []),
                event_id=sections_mod.generate_ulid(), ts=now,
                actor=_section_actor(claims), surface=_derive_write_surface(event, claims),
                op=_p72_patch_op, rejection_code="REVISION_CONFLICT", anchor=None,
                before_hash=current_content_hash, before_version=current_version,
                document_bytes=int(existing.get("size_bytes", {}).get("N", "0")),
                caused_by=body.get("caused_by"), idempotency_key=body.get("idempotency_key"),
            )
            return _error(
                409,
                f"If-Match revision mismatch: client expected revision '{precondition_raw}', "
                f"server is at revision {current_version}.",
                code="REVISION_CONFLICT",
                document_id=document_id,
                expected_revision=precondition_raw,
                current_revision=current_version,
                current=_deserialize_item(existing),
            )
        if precondition_kind == "hash" and precondition_raw != current_content_hash:
            _append_rejected_event(
                document_id=document_id, project_id=project_id,
                existing_history_attr=existing.get("history", {}).get("L", []),
                event_id=sections_mod.generate_ulid(), ts=now,
                actor=_section_actor(claims), surface=_derive_write_surface(event, claims),
                op=_p72_patch_op, rejection_code="CONTENT_HASH_MISMATCH", anchor=None,
                before_hash=current_content_hash, before_version=current_version,
                document_bytes=int(existing.get("size_bytes", {}).get("N", "0")),
                caused_by=body.get("caused_by"), idempotency_key=body.get("idempotency_key"),
            )
            return _error(
                412,
                (
                    f"Content-hash precondition mismatch: client expected hash "
                    f"'{precondition_raw}', server is at '{current_content_hash}'."
                ),
                code="CONTENT_HASH_MISMATCH",
                document_id=document_id,
                expected_hash=precondition_raw,
                current_hash=current_content_hash,
                current_version=current_version,
                updated_at=str(existing.get("updated_at", {}).get("S", "")),
                recommended_next_actions=[
                    "re-read digest via documents.manifest and retry",
                ],
            )

    # ENC-FTR-078 AC-3 / AC-19: determine final_subtype for subsequent validations.
    # existing_subtype is the pre-patch value (may be a legacy read-only value for
    # grandfathered records). final_subtype is the post-patch target — either the
    # existing value, or a newly-requested enum value that must pass the allow-list.
    existing_subtype = existing.get("document_subtype", {}).get("S", "general")
    final_subtype = existing_subtype
    _subtype_change_staged = False

    # Build update expression
    # ENC-PLN-014 / ENC-FTR-065: idempotently backfill record_type on every patch
    # so existing documents created before the stamping fix become routable by
    # graph_sync once their next mutation flows through DynamoDB Streams.
    expr_parts = [
        "updated_at = :ts",
        "record_type = if_not_exists(record_type, :rtype)",
        "#ver = #ver + :one",
    ]
    attr_names: Dict[str, str] = {"#ver": "version"}
    attr_values: Dict[str, Dict] = {
        ":ts": {"S": now},
        ":one": {"N": "1"},
        ":rtype": {"S": "document"},
    }
    compliance: Optional[Dict[str, Any]] = None
    # ENC-TSK-P70 AC-3: guarded (precondition-bearing) content writes go through a
    # version-suffixed staging key first; this tracks the staging key so the final
    # UpdateItem block below knows whether to promote it (success) or delete it
    # best-effort (ConditionalCheckFailedException). Unguarded writes leave this None
    # and use the pre-existing direct-to-canonical-key path (AC-4).
    _p70_staging_key: Optional[str] = None
    # ENC-ISS-763 (P0 fix, filed against ENC-TSK-P70): the ConditionExpression
    # below is EITHER "content_hash = :expected_hash" (hash form) OR
    # "#ver = :expected" (version form / absent-precondition race-safety net)
    # — never both — so ExpressionAttributeValues must carry exactly the one
    # placeholder the chosen ConditionExpression actually references.
    # DynamoDB's UpdateItem rejects any value present in
    # ExpressionAttributeValues but unreferenced by the expressions
    # ("ValidationException: ... unused in expressions"), which is exactly
    # what happened in gamma: :expected was always set unconditionally, so
    # every hash-form (the common case) guarded write 500'd.
    if precondition_kind == "hash":
        # AC-3: single UpdateItem ConditionExpression content_hash = :expected_hash
        # for the hash form (replaces the version-counter condition for this write).
        attr_values[":expected_hash"] = {"S": current_content_hash}
    else:
        attr_values[":expected"] = {"N": str(current_version)}

    # ENC-FTR-078 AC-3: document_subtype patch validation (strict allow-list).
    # AC-19 backward compat: legacy values are readable but cannot be re-written.
    if "document_subtype" in body:
        requested_subtype = str(body["document_subtype"]).strip().lower()
        if not requested_subtype:
            return _error(400, "document_subtype, if present, must be a non-empty string.")
        if requested_subtype not in DOCUMENT_SUBTYPES:
            if requested_subtype in DOCUMENT_SUBTYPES_LEGACY_READ_ONLY:
                return _error(
                    400,
                    (
                        f"Cannot patch document_subtype to legacy-readable-only value "
                        f"'{requested_subtype}'. Allowed values: {sorted(DOCUMENT_SUBTYPES)}. "
                        f"{_ENUM_REDIRECT_MSG}"
                    ),
                    code="document_subtype_not_in_enum",
                    allowed_values=sorted(DOCUMENT_SUBTYPES),
                    legacy_readable_only=sorted(DOCUMENT_SUBTYPES_LEGACY_READ_ONLY),
                    subtypepattern_redirect=_ENUM_REDIRECT_MSG,
                )
            return _error(
                400,
                (
                    f"Invalid document_subtype '{requested_subtype}'. Must be one of: "
                    f"{sorted(DOCUMENT_SUBTYPES)}. {_ENUM_REDIRECT_MSG}"
                ),
                code="document_subtype_not_in_enum",
                allowed_values=sorted(DOCUMENT_SUBTYPES),
                subtypepattern_redirect=_ENUM_REDIRECT_MSG,
            )
        final_subtype = requested_subtype
        if requested_subtype != existing_subtype:
            expr_parts.append("document_subtype = :ds_new")
            attr_values[":ds_new"] = {"S": requested_subtype}
            _subtype_change_staged = True

    # Updatable metadata fields
    if "title" in body:
        title = str(body["title"]).strip()
        if not title or len(title) > MAX_TITLE_LENGTH:
            return _error(400, f"Title must be 1-{MAX_TITLE_LENGTH} characters.")
        # ENC-FTR-078 AC-15 / ENC-FTR-152 AC-3: title colon-prefix rule on the post-patch subtype.
        title_prefix_error = _title_colon_prefix_error(title, final_subtype, in_patch=True)
        if title_prefix_error:
            return title_prefix_error
        expr_parts.append("title = :title")
        attr_values[":title"] = {"S": title}

    if "description" in body:
        expr_parts.append("description = :desc")
        attr_values[":desc"] = {"S": str(body["description"]).strip()[:MAX_DESCRIPTION_LENGTH]}

    # ENC-TSK-C08 / ENC-FTR-064 / ENC-FTR-065: provenance field patches. The HCE
    # GDMP Stage 2 path PATCHes informed_by alongside document_maturity_state to
    # advance compliant -> contextualized; consolidated_from / proposed_by /
    # fsrs_initial_stability are set at candidate creation but patchable for
    # backfill. Reuses the shared validator so PUT and PATCH stay in lockstep.
    _provenance_patch = _extract_provenance_fields(body)
    if _provenance_patch.get("error"):
        return _error(400, _provenance_patch["error"])
    for _pfield, _pval in _provenance_patch["item_fields"].items():
        _alias = f"#prov_{_pfield}"
        attr_names[_alias] = _pfield
        expr_parts.append(f"{_alias} = :{_pfield}")
        attr_values[f":{_pfield}"] = _pval

    if "related_items" in body:
        items = body["related_items"]
        if not isinstance(items, list):
            return _error(400, "'related_items' must be an array.")
        items = [str(r).strip() for r in items[:MAX_RELATED_ITEMS] if str(r).strip()]
        # ENC-FTR-078 AC-7: context-node edge-density re-validation on PATCH when related_items touched.
        if final_subtype == "context-node" and len(items) < N_MIN_CONTEXT_NODE:
            return _error(
                400,
                (
                    f"context-node requires at least {N_MIN_CONTEXT_NODE} related_items "
                    f"for edge density. Received {len(items)}."
                ),
                code="context_node_edge_density_insufficient",
                measured=len(items),
                min=N_MIN_CONTEXT_NODE,
                dictionary_entity="document.context-node",
            )
        # ENC-FTR-078 AC-14: skill edge-density re-validation on PATCH when related_items touched.
        if final_subtype == "skill" and len(items) < N_MIN_SKILL:
            return _error(
                400,
                (
                    f"skill requires at least {N_MIN_SKILL} related_items for edge density. "
                    f"Received {len(items)}."
                ),
                code="skill_edge_density_insufficient",
                measured=len(items),
                min=N_MIN_SKILL,
                dictionary_entity="document.skill",
            )
        expr_parts.append("related_items = :ri")
        attr_values[":ri"] = _serialize_list(items)
        # ENC-TSK-L07: captured under its own name — `items` is reused generically
        # elsewhere in this handler and must not be relied on after this block.
        _l07_new_related_items = items

    if "keywords" in body:
        kws = body["keywords"]
        if not isinstance(kws, list):
            return _error(400, "'keywords' must be an array.")
        kws = [str(k).strip().lower() for k in kws[:MAX_KEYWORDS] if str(k).strip()]
        expr_parts.append("keywords = :kw")
        attr_values[":kw"] = _serialize_list(kws)

    # ENC-FTR-078 AC-16: subtypepattern PATCH.
    # Valid only when final_subtype == 'doc'. Canonicalize + format validate.
    if "subtypepattern" in body:
        sp_value = body["subtypepattern"]
        if sp_value is None or sp_value == "":
            # Empty string / None clears the field (stores blank, logically absent).
            expr_parts.append("subtypepattern = :sp")
            attr_values[":sp"] = {"S": ""}
        else:
            if final_subtype != "doc":
                return _error(
                    400,
                    (
                        f"Field 'subtypepattern' is valid only when document_subtype='doc'. "
                        f"Resulting subtype for this patch: '{final_subtype}'."
                    ),
                    code="subtypepattern_wrong_subtype",
                    document_subtype=final_subtype,
                    dictionary_entity="document.doc",
                )
            sp_canonical = _canonicalize_subtypepattern(sp_value)
            if sp_canonical is None or not SUBTYPEPATTERN_REGEX.match(sp_canonical):
                return _error(
                    400,
                    (
                        f"Field 'subtypepattern' has invalid format. Canonical form must match "
                        f"^[a-z-]+$. Received: {sp_value!r}"
                        + (f" -> canonicalized to {sp_canonical!r}" if sp_canonical is not None else "")
                    ),
                    code="subtypepattern_invalid_format",
                    invalid_value=sp_value,
                    canonical_attempt=sp_canonical,
                    dictionary_entity="document.doc",
                )
            # ENC-FTR-152 AC-4: a graduated pattern has exactly one write path.
            if sp_canonical in GRADUATED_SUBTYPEPATTERNS:
                return _subtypepattern_graduated_error(sp_canonical)
            expr_parts.append("subtypepattern = :sp")
            attr_values[":sp"] = {"S": sp_canonical}
    elif (
        _subtype_change_staged
        and final_subtype != "doc"
        and existing.get("subtypepattern", {}).get("S", "")
    ):
        # ENC-FTR-152: subtypepattern is doc-only, so a patch that moves a document off
        # 'doc' clears the stale value rather than leaving it on the new subtype.
        expr_parts.append("subtypepattern = :sp")
        attr_values[":sp"] = {"S": ""}

    if "status" in body:
        status = str(body["status"]).strip().lower()
        # ENC-ISS-158: For handoff documents, accept handoff lifecycle values
        # and route them to handoff_status instead of the document-level status.
        _patch_subtype = existing.get("document_subtype", {}).get("S", "general")
        if _patch_subtype == "handoff" and status in HANDOFF_STATUSES:
            if "handoff_status" not in body:
                body["handoff_status"] = status
        elif status not in ("active", "archived"):
            return _error(400, "Status must be 'active' or 'archived'.")
        else:
            expr_parts.append("#status = :status")
            attr_names["#status"] = "status"
            attr_values[":status"] = {"S": status}

    if "file_name" in body:
        file_name = str(body.get("file_name") or "").strip()
        if not file_name or not _is_allowed_file_name(file_name):
            return _error(
                400,
                f"file_name must end with one of: {', '.join(sorted(ALLOWED_FILE_EXTENSIONS))}",
            )
        expr_parts.append("file_name = :file_name")
        attr_values[":file_name"] = {"S": file_name}

    # ENC-TSK-C10 / ENC-FTR-065: Document maturity state update
    if "document_maturity_state" in body:
        VALID_MATURITY_STATES_PATCH = {"raw", "compliant", "contextualized", "mature"}
        dms = str(body["document_maturity_state"]).strip().lower()
        if dms not in VALID_MATURITY_STATES_PATCH:
            return _error(
                400,
                f"Invalid document_maturity_state '{dms}'. "
                f"Must be one of: {', '.join(sorted(VALID_MATURITY_STATES_PATCH))}",
            )
        expr_parts.append("document_maturity_state = :dms")
        attr_values[":dms"] = {"S": dms}

    # Handoff status transitions (ENC-FTR-061); lesson-candidate curation-state
    # transitions (ENC-TSK-J46 / ENC-FTR-096 Ph2) reuse the same attribute.
    current_subtype = existing.get("document_subtype", {}).get("S", "general")
    if "handoff_status" in body:
        is_candidate = current_subtype == "lesson-candidate"
        if current_subtype != "handoff" and not is_candidate:
            return _error(400, "Cannot set handoff_status on a document of this subtype.")
        valid_statuses = CANDIDATE_STATUSES if is_candidate else HANDOFF_STATUSES
        transitions = CANDIDATE_STATUS_TRANSITIONS if is_candidate else HANDOFF_STATUS_TRANSITIONS
        new_handoff_status = str(body["handoff_status"]).strip().lower()
        if is_candidate and new_handoff_status in CANDIDATE_GATED_TRANSITIONS and not _is_cognito_session(claims):
            return _error(
                403,
                "Approving or rejecting a lesson candidate requires Cognito authentication "
                "(PWA session only) -- no agent session may promote a lesson candidate autonomously.",
            )
        if new_handoff_status not in valid_statuses:
            return _error(400, f"Invalid handoff_status '{new_handoff_status}'. Must be one of: {', '.join(sorted(valid_statuses))}")
        current_handoff_status = existing.get("handoff_status", {}).get("S", "pending")
        allowed = transitions.get(current_handoff_status, set())
        if new_handoff_status != current_handoff_status and new_handoff_status not in allowed:
            return _error(
                400,
                f"Cannot transition handoff_status from '{current_handoff_status}' to '{new_handoff_status}'. "
                f"Allowed transitions: {', '.join(sorted(allowed)) if allowed else 'none (terminal state)'}",
            )
        expr_parts.append("handoff_status = :hs")
        attr_values[":hs"] = {"S": new_handoff_status}
        # Record claim metadata
        if new_handoff_status == "claimed":
            claimed_by = claims.get("email") or claims.get("sub", "unknown")
            expr_parts.append("claimed_by = :cb")
            expr_parts.append("claimed_at = :ca")
            attr_values[":cb"] = {"S": claimed_by}
            attr_values[":ca"] = {"S": now}

    # Handoff metadata fields (only on handoff documents)
    if current_subtype == "handoff":
        if "prerequisite_state" in body:
            expr_parts.append("prerequisite_state = :ps")
            attr_values[":ps"] = {"S": str(body["prerequisite_state"]).strip()}
        if "verification_criteria" in body:
            expr_parts.append("verification_criteria = :vc")
            attr_values[":vc"] = {"S": str(body["verification_criteria"]).strip()}
        if "action_checklist" in body:
            checklist = body["action_checklist"]
            if not isinstance(checklist, list):
                return _error(400, "'action_checklist' must be an array of strings.")
            expr_parts.append("action_checklist = :acl")
            attr_values[":acl"] = _serialize_list([str(a).strip() for a in checklist if str(a).strip()])
        if "expires_at" in body:
            expr_parts.append("expires_at = :exp")
            attr_values[":exp"] = {"S": str(body["expires_at"]).strip()}

    # Mutual exclusion: content vs append_content (ENC-ISS-239)
    if "content" in body and "append_content" in body:
        return _error(
            400,
            "Cannot specify both 'content' and 'append_content' — they are mutually exclusive.",
        )

    # COE status transitions (ENC-FTR-077)
    if "coe_status" in body:
        if current_subtype != "coe":
            return _error(400, "Cannot set coe_status on a non-COE document.")
        new_coe_status = str(body["coe_status"]).strip().lower()
        if new_coe_status not in COE_STATUSES:
            return _error(400, f"Invalid coe_status '{new_coe_status}'. Must be one of: {', '.join(sorted(COE_STATUSES))}")
        current_coe_status = existing.get("coe_status", {}).get("S", "drafting")
        allowed_coe = COE_STATUS_TRANSITIONS.get(current_coe_status, set())
        if new_coe_status != current_coe_status and new_coe_status not in allowed_coe:
            return _error(
                400,
                f"Cannot transition coe_status from '{current_coe_status}' to '{new_coe_status}'. "
                f"Allowed transitions: {', '.join(sorted(allowed_coe)) if allowed_coe else 'none (terminal state)'}",
            )
        expr_parts.append("coe_status = :cs")
        attr_values[":cs"] = {"S": new_coe_status}

    # Wave status transitions (ENC-FTR-077)
    if "wave_status" in body:
        if current_subtype != "wave":
            return _error(400, "Cannot set wave_status on a non-wave document.")
        new_wave_status = str(body["wave_status"]).strip().lower()
        if new_wave_status not in WAVE_STATUSES:
            return _error(400, f"Invalid wave_status '{new_wave_status}'. Must be one of: {', '.join(sorted(WAVE_STATUSES))}")
        current_wave_status = existing.get("wave_status", {}).get("S", "active")
        allowed_wave = WAVE_STATUS_TRANSITIONS.get(current_wave_status, set())
        if new_wave_status != current_wave_status and new_wave_status not in allowed_wave:
            return _error(
                400,
                f"Cannot transition wave_status from '{current_wave_status}' to '{new_wave_status}'. "
                f"Allowed transitions: {', '.join(sorted(allowed_wave)) if allowed_wave else 'none (terminal state)'}",
            )
        expr_parts.append("wave_status = :ws")
        attr_values[":ws"] = {"S": new_wave_status}

    # plan_anchor_id immutability (ENC-FTR-077)
    if "plan_anchor_id" in body:
        return _error(400, "plan_anchor_id is immutable after wave document creation.")

    # ENC-FTR-078 AC-8, AC-9, AC-12, AC-13: skill subtype field patches.
    # Only permitted when final_subtype == 'skill'. Re-run cap / spec validators.
    skill_field_keys = ("full_description", "claude_description", "agentskills_manifest",
                        "agentskills_spec_version", "runtime_variants")
    if any(k in body for k in skill_field_keys):
        if final_subtype != "skill":
            return _error(
                400,
                (
                    f"Fields {[k for k in skill_field_keys if k in body]} are valid only when "
                    f"document_subtype='skill'. Resulting subtype for this patch: '{final_subtype}'."
                ),
                code="skill_fields_wrong_subtype",
                document_subtype=final_subtype,
                dictionary_entity="document.skill",
            )

        if "full_description" in body:
            fd = body["full_description"]
            if not isinstance(fd, str) or not fd.strip():
                return _error(
                    400,
                    "full_description must be a non-empty string when patched.",
                    code="skill_full_description_missing",
                    dictionary_entity="document.skill",
                )
            if len(fd) > CAP_SKILL_FULL_DESC:
                return _error(
                    400,
                    (
                        f"skill full_description length {len(fd)} exceeds "
                        f"CAP_SKILL_FULL_DESC = {CAP_SKILL_FULL_DESC} characters."
                    ),
                    code="skill_full_description_invalid",
                    measured=len(fd),
                    cap=CAP_SKILL_FULL_DESC,
                    dictionary_entity="document.skill",
                )
            expr_parts.append("full_description = :fd")
            attr_values[":fd"] = {"S": fd}

        if "claude_description" in body:
            cd = body["claude_description"]
            if not isinstance(cd, str) or not cd.strip():
                return _error(
                    400,
                    "claude_description must be a non-empty string when patched.",
                    code="skill_claude_description_missing",
                    dictionary_entity="document.skill",
                )
            if len(cd) > CAP_SKILL_CLAUDE_DESC:
                return _error(
                    400,
                    (
                        f"skill claude_description length {len(cd)} exceeds "
                        f"Claude SKILL.md hard ceiling of {CAP_SKILL_CLAUDE_DESC} characters."
                    ),
                    code="skill_claude_description_too_long",
                    measured=len(cd),
                    cap=CAP_SKILL_CLAUDE_DESC,
                    dictionary_entity="document.skill",
                )
            expr_parts.append("claude_description = :cd")
            attr_values[":cd"] = {"S": cd}

        if "agentskills_manifest" in body or "agentskills_spec_version" in body:
            # If either field is touched, both must be valid together (validator runs against pinned version).
            new_manifest = body.get("agentskills_manifest")
            new_version = body.get("agentskills_spec_version")
            # Fall back to existing values for whichever is not being patched.
            if new_manifest is None:
                existing_manifest_str = existing.get("agentskills_manifest", {}).get("S", "")
                try:
                    new_manifest = json.loads(existing_manifest_str) if existing_manifest_str else None
                except Exception:
                    new_manifest = None
            if new_version is None:
                new_version = existing.get("agentskills_spec_version", {}).get("S", "")
            if new_manifest is None:
                return _error(
                    400,
                    "agentskills_manifest is missing and cannot be inferred from existing record.",
                    code="skill_agentskills_manifest_missing",
                    dictionary_entity="document.skill",
                )
            if not isinstance(new_version, str) or not new_version.strip():
                return _error(
                    400,
                    "agentskills_spec_version must be a non-empty string.",
                    code="skill_agentskills_spec_version_missing",
                    dictionary_entity="document.skill",
                )
            manifest_err = _validate_agentskills_manifest(new_manifest, new_version.strip())
            if manifest_err is not None:
                return _error(
                    400,
                    manifest_err["message"],
                    code=manifest_err["code"],
                    validator_output=manifest_err["details"],
                    dictionary_entity="document.skill",
                )
            if "agentskills_manifest" in body:
                expr_parts.append("agentskills_manifest = :am")
                attr_values[":am"] = {"S": json.dumps(new_manifest)}
            if "agentskills_spec_version" in body:
                expr_parts.append("agentskills_spec_version = :asv")
                attr_values[":asv"] = {"S": new_version.strip()}

        if "runtime_variants" in body:
            rv = body["runtime_variants"]
            if rv is None:
                rv = {}
            if not isinstance(rv, dict):
                return _error(
                    400,
                    "runtime_variants must be a JSON object (empty {} is valid).",
                    code="skill_runtime_variants_invalid",
                    measured_type=type(rv).__name__,
                    dictionary_entity="document.skill",
                )
            expr_parts.append("runtime_variants = :rv")
            attr_values[":rv"] = {"S": json.dumps(rv)}

    # COE edge density re-validation on related_items change (ENC-FTR-077)
    if "related_items" in body and current_subtype == "coe":
        patched_items = [str(r).strip() for r in body["related_items"][:MAX_RELATED_ITEMS] if str(r).strip()]
        missing_edges = []
        if not any("-FTR-" in item for item in patched_items):
            missing_edges.append("feature (*-FTR-*)")
        if not any("-LSN-" in item for item in patched_items):
            missing_edges.append("lesson (*-LSN-*)")
        if not any("-ISS-" in item for item in patched_items):
            missing_edges.append("issue (*-ISS-*)")
        if missing_edges:
            return _error(
                400,
                "COE requires minimum edge density: related_items must include "
                ">= 1 feature (*-FTR-*), >= 1 lesson (*-LSN-*), >= 1 issue (*-ISS-*). "
                f"Missing: {', '.join(missing_edges)}",
            )

    # Content update — re-upload to S3
    if "content" in body:
        content = body["content"]
        if content is None or not isinstance(content, str) or not content:
            return _error(400, "Field 'content' must be a non-empty string.")
        if len(content.encode("utf-8")) > MAX_CONTENT_SIZE:
            return _error(400, f"Content must be 1-{MAX_CONTENT_SIZE} bytes.")
        # ENC-FTR-078 AC-5: context-node cap re-validation on PATCH when content touched.
        if final_subtype == "context-node":
            readable_body_length = _measure_context_node_readable_body(content)
            if readable_body_length > CAP_CONTEXT_NODE:
                return _error(
                    400,
                    (
                        f"context-node readable body length {readable_body_length} exceeds "
                        f"CAP_CONTEXT_NODE = {CAP_CONTEXT_NODE} characters."
                    ),
                    code="context_node_cap_exceeded",
                    measured=readable_body_length,
                    cap=CAP_CONTEXT_NODE,
                    dictionary_entity="document.context-node",
                    derivation_doc="DOC-B5F1BC281F02",
                )
            expr_parts.append("readable_body_length = :rbl")
            attr_values[":rbl"] = {"N": str(readable_body_length)}
        try:
            compliance = _evaluate_markdown_compliance(content, document_subtype=final_subtype)
            if _WA:
                _WA["extra"]["document_subtype"] = final_subtype
            if MIN_COMPLIANCE_SCORE > 0 and compliance["compliance_score"] < MIN_COMPLIANCE_SCORE:
                return _error(
                    400,
                    (
                        f"Document compliance_score {compliance['compliance_score']} is below "
                        f"minimum required score {MIN_COMPLIANCE_SCORE}."
                    ),
                    compliance_score=compliance["compliance_score"],
                    compliance_warnings=compliance["compliance_warnings"],
                )
            # ENC-TSK-P70 AC-3: guarded writes stage to a version-suffixed key first
            # and only promote to canonical after the conditional UpdateItem below
            # succeeds; unguarded writes keep the pre-existing direct-to-canonical
            # path (AC-4).
            if precondition_kind is not None:
                s3_key, content_hash, size_bytes = _upload_content_staged(
                    project_id, document_id, content, current_version + 1,
                )
                _p70_staging_key = s3_key
                s3_key = _s3_key(project_id, document_id)
            else:
                # ENC-TSK-P72 AC-4: unguarded writes skip the stage-then-promote
                # dance but _upload_content(version=...) still leaves a version
                # snapshot behind.
                s3_key, content_hash, size_bytes = _upload_content(
                    project_id, document_id, content, version=current_version + 1,
                )
            # ENC-TSK-P69 / AC-4: recompute + persist the outline on every content write.
            outline_entries = outline_mod.compute_outline(content)
            expr_parts.append("content_hash = :hash")
            expr_parts.append("size_bytes = :size")
            expr_parts.append("s3_key = :s3k")
            expr_parts.append("compliance_score = :cscore")
            expr_parts.append("compliance_warnings = :cwarnings")
            expr_parts.append("compliance_checked_at = :cchecked")
            expr_parts.append("outline = :outline")
            attr_values[":hash"] = {"S": content_hash}
            attr_values[":size"] = {"N": str(size_bytes)}
            attr_values[":s3k"] = {"S": s3_key}
            attr_values[":cscore"] = {"N": str(compliance["compliance_score"])}
            attr_values[":cwarnings"] = _serialize_list(compliance["compliance_warnings"])
            attr_values[":cchecked"] = {"S": now}
            attr_values[":outline"] = {"S": json.dumps(outline_entries)}
        except Exception as exc:
            logger.error("S3 upload (edit) failed: %s", exc)
            return _error(500, "Failed to update document content.")

    # Append content — read-modify-write cycle (ENC-ISS-239 / ENC-TSK-E50 / ENC-TSK-E51)
    if "append_content" in body:
        append_text = body["append_content"]
        if append_text is None or not isinstance(append_text, str) or not append_text:
            return _error(400, "Field 'append_content' must be a non-empty string.")

        # --- Handoff reply block validation (ENC-TSK-E50) ---
        if current_subtype == "handoff":
            fm, fm_err = _parse_reply_frontmatter(append_text)
            if fm_err:
                return _error(
                    400,
                    f"Handoff reply block validation failed: {fm_err}",
                )
            validation_err = _validate_reply_block(fm, require_handoff_ref=True)
            if validation_err:
                return _error(
                    400,
                    f"Handoff reply block validation failed: {validation_err}",
                )
            # Track reply metadata on the handoff document
            expr_parts.append("reply_count = if_not_exists(reply_count, :zero) + :one")
            expr_parts.append("last_reply_at = :lra")
            attr_values[":zero"] = {"N": "0"}
            attr_values[":lra"] = {"S": now}

        # --- Wave multi-author append validation (ENC-TSK-E51) ---
        elif current_subtype == "wave":
            fm, fm_err = _parse_reply_frontmatter(append_text)
            if fm_err:
                return _error(
                    400,
                    f"Wave append validation failed: {fm_err}",
                )
            validation_err = _validate_reply_block(fm, require_handoff_ref=False)
            if validation_err:
                return _error(
                    400,
                    f"Wave append validation failed: {validation_err}",
                )
            # Track append metadata on the wave document
            expr_parts.append("append_count = if_not_exists(append_count, :zero) + :one")
            expr_parts.append("last_append_at = :laa")
            attr_values[":zero"] = {"N": "0"}
            attr_values[":laa"] = {"S": now}

        # Non-handoff/wave: format-agnostic general append (no validation)

        try:
            existing_content = _get_content(
                project_id,
                document_id,
                stored_s3_key=existing.get("s3_key", {}).get("S"),
                stored_s3_bucket=existing.get("s3_bucket", {}).get("S"),
            )
            if existing_content is None:
                existing_content = ""
            new_content = existing_content + "\n\n" + str(append_text)
            if len(new_content.encode("utf-8")) > MAX_CONTENT_SIZE:
                return _error(400, f"Appended content exceeds maximum size of {MAX_CONTENT_SIZE} bytes.")
            compliance = _evaluate_markdown_compliance(new_content)
            # ENC-TSK-P70 AC-3: same stage-then-promote pattern as the content-field
            # path above (mutually exclusive with it — content/append_content are
            # already validated as mutually exclusive earlier in this handler).
            if precondition_kind is not None:
                s3_key, content_hash, size_bytes = _upload_content_staged(
                    project_id, document_id, new_content, current_version + 1,
                )
                _p70_staging_key = s3_key
                s3_key = _s3_key(project_id, document_id)
            else:
                # ENC-TSK-P72 AC-4: unguarded writes skip the stage-then-promote
                # dance but _upload_content(version=...) still leaves a version
                # snapshot behind.
                s3_key, content_hash, size_bytes = _upload_content(
                    project_id, document_id, new_content, version=current_version + 1,
                )
            # ENC-TSK-P69 / AC-4: recompute + persist the outline on every content write.
            outline_entries = outline_mod.compute_outline(new_content)
            expr_parts.append("content_hash = :hash")
            expr_parts.append("size_bytes = :size")
            expr_parts.append("s3_key = :s3k")
            expr_parts.append("compliance_score = :cscore")
            expr_parts.append("compliance_warnings = :cwarnings")
            expr_parts.append("compliance_checked_at = :cchecked")
            expr_parts.append("outline = :outline")
            attr_values[":hash"] = {"S": content_hash}
            attr_values[":size"] = {"N": str(size_bytes)}
            attr_values[":s3k"] = {"S": s3_key}
            attr_values[":outline"] = {"S": json.dumps(outline_entries)}
            attr_values[":cscore"] = {"N": str(compliance["compliance_score"])}
            attr_values[":cwarnings"] = _serialize_list(compliance["compliance_warnings"])
            attr_values[":cchecked"] = {"S": now}
        except Exception as exc:
            logger.error("S3 append content failed: %s", exc)
            return _error(500, "Failed to append document content.")

    # ENC-TSK-P72 AC-1 / AC-3 / AC-7: build this write's history_event and fold
    # its append (with sidecar-rollover handling) plus the version_seq/feed_scope
    # stamp into the SAME expr_parts/attr_values this handler's single UpdateItem
    # already accumulates — so the event can never exist without its body change
    # (AC-1) and every write path stamps version_seq (AC-7).
    if _p72_patch_op == "append_content":
        # dictionary contract: patch_bytes is the size of the delta applied;
        # null for whole-document put/patch (a full replace, not a delta).
        _p72_patch_bytes: Optional[int] = len(str(body.get("append_content") or "").encode("utf-8"))
    else:
        _p72_patch_bytes = None
    if _p72_patch_op in ("patch", "append_content"):
        _p72_after_hash = content_hash
        _p72_document_bytes = size_bytes
        _p72_fields_changed: List[str] = []
    else:
        _p72_after_hash = current_content_hash
        _p72_document_bytes = int(existing.get("size_bytes", {}).get("N", "0"))
        _p72_fields_changed = sorted(
            k for k in body.keys() if k not in ("content", "append_content", "if_match", "caused_by", "idempotency_key")
        )
    _p72_history_event = _section_history_event(
        event_id=sections_mod.generate_ulid(), ts=now,
        actor=_section_actor(claims), surface=_derive_write_surface(event, claims),
        op=_p72_patch_op, anchor=None,
        before_hash=current_content_hash, after_hash=_p72_after_hash,
        before_version=current_version, after_version=current_version + 1,
        patch_bytes=_p72_patch_bytes, document_bytes=_p72_document_bytes,
        caused_by=body.get("caused_by"), idempotency_key=body.get("idempotency_key"),
        fields_changed=_p72_fields_changed,
    )
    _p72_hist_set_clauses, _p72_hist_values = _history_append_parts(
        existing.get("history", {}).get("L", []), _p72_history_event, project_id, document_id,
    )
    _p72_vseq_set_clauses, _p72_vseq_values = _document_version_seq_update_parts()
    expr_parts.extend(_p72_hist_set_clauses)
    expr_parts.extend(_p72_vseq_set_clauses)
    attr_values.update(_p72_hist_values)
    attr_values.update(_p72_vseq_values)

    update_expr = "SET " + ", ".join(expr_parts)

    # ENC-TSK-P70 AC-3: the comparison and the metadata write are a single
    # UpdateItem — content_hash = :expected_hash for the hash-form precondition,
    # else the pre-existing version = :expected (L47 counter form / internal
    # race-safety net for the unguarded case).
    _p70_condition_expression = (
        "content_hash = :expected_hash" if precondition_kind == "hash" else "#ver = :expected"
    )

    # ENC-TSK-S28-0D: the receipt is fixed BEFORE the write so the audit item / idempotency marker
    # (same transaction as the conditional Update) carry its hash / exact body.
    payload: Dict[str, Any] = {
        "success": True,
        "document_id": document_id,
        "updated_at": now,
        "version": current_version + 1,
    }
    if compliance is not None:
        payload["compliance_score"] = compliance["compliance_score"]
        payload["compliance_warnings"] = compliance["compliance_warnings"]
    # ENC-TSK-P70 AC-4: absence of any precondition preserves the pre-existing
    # unconditional write, flagged in the response, with a fire-and-forget metric.
    if precondition_absent:
        payload["precondition_absent"] = True
    _s28_receipt = json.dumps(payload)
    _s28_rhash = _s28_receipt_hash(_s28_receipt)
    _s28_ops: List[Dict] = [
        {"Update": {
            "TableName": DOCUMENTS_TABLE,
            "Key": {"document_id": {"S": document_id}},
            "UpdateExpression": update_expr,
            "ConditionExpression": _p70_condition_expression,
            "ExpressionAttributeNames": attr_names,
            "ExpressionAttributeValues": attr_values,
        }},
        _s28_audit_put(DOCUMENTS_TABLE, "update", project_id, document_id, 200, _s28_rhash,
                       _section_actor(claims)),
    ]
    if _s28_key_val:
        _s28_ops.append(_s28_marker_put(
            DOCUMENTS_TABLE, project_id, _s28_key_val, document_id, "update", 200, _s28_receipt, _s28_rhash))

    try:
        try:
            _wf_before_commit()
            _s28_commit(DOCUMENTS_TABLE, _s28_ops)
        except ClientError as _s28_txn_exc:
            _codes = _s28_txn_codes(_s28_txn_exc)
            if not _codes:
                raise
            if _s28_key_val and len(_codes) >= len(_s28_ops) and _codes[len(_s28_ops) - 1] == "ConditionalCheckFailed":
                _stored = _s28_idem_lookup(DOCUMENTS_TABLE, project_id, _s28_key_val)
                if _stored is not None:
                    raise _IdemReplay(_stored)
            if _codes[0] == "ConditionalCheckFailed":  # precondition lost the race: existing 409/412 handling
                raise ddb.exceptions.ConditionalCheckFailedException(
                    {"Error": {"Code": "ConditionalCheckFailedException", "Message": "precondition failed"}},
                    "UpdateItem",
                ) from _s28_txn_exc
            raise
    except _IdemReplay as _s28_rep:
        if _p70_staging_key is not None:
            _delete_s3_object_best_effort(_p70_staging_key)
        return _s28_replay_response(_s28_rep.receipt)
    except ddb.exceptions.ConditionalCheckFailedException:
        # ENC-TSK-P70 AC-3: a losing guarded writer must not leave its staged S3
        # object behind — delete it best-effort (WARNING-logged orphan on failure)
        # rather than ever letting it reach the canonical key.
        if _p70_staging_key is not None:
            _delete_s3_object_best_effort(_p70_staging_key)
        try:
            _refreshed_resp = ddb.get_item(
                TableName=DOCUMENTS_TABLE,
                Key={"document_id": {"S": document_id}},
                ConsistentRead=True,
            )
            _refreshed_item_typed = _refreshed_resp.get("Item") or existing
            _refreshed = _deserialize_item(_refreshed_item_typed)
        except Exception:  # noqa: BLE001
            _refreshed_item_typed = existing
            _refreshed = _deserialize_item(existing)
        # ENC-TSK-P72 AC-2: the race lost, but it's still a rejected mutation
        # (412/409) — record it, keyed off the freshly-read current state.
        _append_rejected_event(
            document_id=document_id, project_id=project_id,
            existing_history_attr=_refreshed_item_typed.get("history", {}).get("L", []),
            event_id=sections_mod.generate_ulid(), ts=now,
            actor=_section_actor(claims), surface=_derive_write_surface(event, claims),
            op=_p72_patch_op,
            rejection_code="CONTENT_HASH_MISMATCH" if precondition_kind == "hash" else "REVISION_CONFLICT",
            anchor=None,
            before_hash=str(_refreshed.get("content_hash") or ""),
            before_version=int(_refreshed.get("version") or 0),
            document_bytes=int(_refreshed.get("size_bytes") or 0),
            caused_by=body.get("caused_by"), idempotency_key=body.get("idempotency_key"),
        )
        if precondition_kind == "hash":
            return _error(
                412,
                (
                    "Content-hash precondition mismatch: document was modified "
                    "concurrently. Please re-read the digest and retry."
                ),
                code="CONTENT_HASH_MISMATCH",
                document_id=document_id,
                expected_hash=precondition_raw,
                current_hash=str(_refreshed.get("content_hash") or ""),
                current_version=_refreshed.get("version"),
                updated_at=str(_refreshed.get("updated_at") or ""),
                recommended_next_actions=[
                    "re-read digest via documents.manifest and retry",
                ],
            )
        return _error(
            409,
            "Document was modified concurrently. Please refresh and try again.",
            code="REVISION_CONFLICT",
            document_id=document_id,
            expected_revision=str(current_version),
            current_revision=_refreshed.get("version"),
            current=_refreshed,
        )
    except Exception as exc:
        logger.error("update_item failed: %s", exc)
        if _p70_staging_key is not None:
            _delete_s3_object_best_effort(_p70_staging_key)
        return _error(500, "Database write failed.")

    # ENC-TSK-P70 AC-3: conditional write succeeded — promote the staged content
    # to the canonical key now (never before the condition passed).
    if _p70_staging_key is not None:
        try:
            _promote_staged_content(_p70_staging_key, project_id, document_id)
        except Exception as exc:  # noqa: BLE001
            # Metadata already committed pointing at the canonical key; log loudly
            # but don't fail the (already-successful) request over a copy hiccup.
            logger.error(
                "[ENC-TSK-P70] staged content promote failed after successful "
                "conditional update: staging_key=%s document_id=%s err=%s",
                _p70_staging_key, document_id, exc,
            )

    # ENC-TSK-L07 (B65 AC-5/AC-7): mirror any newly-added related_items onto each
    # target's related_document_ids.
    if "related_items" in body:
        try:
            old_related_items = [
                s.get("S", "") for s in existing.get("related_items", {}).get("L", [])
            ]
            _mirror_related_items_to_tracker(
                project_id, document_id, old_related_items, _l07_new_related_items,
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("[ENC-TSK-L07] related_items mirror on patch failed (non-fatal): %s", exc)

    logger.info("document updated: %s", document_id)
    if precondition_absent:
        _emit_legacy_write_unguarded_metric(project_id, _derive_write_surface(event, claims))
    return _response(200, payload)


# ---------------------------------------------------------------------------
# ENC-TSK-P71: POST /documents/{document_id}/sections — heading-anchored
# section patch (FR-B1-13..25). Anchor resolution / section extent lean on
# outline.compute_outline (ENC-TSK-P69); the atomic staged write + content-
# hash precondition reuse the exact ENC-TSK-P70 helpers (_upload_content_staged
# / _promote_staged_content / _delete_s3_object_best_effort / _s3_key).
# Pure editing logic (anchor resolution, op application, rebasing, block-id
# stamping) lives entirely in sections.py — no boto3 there, so ELR can vendor
# it via .build_extras the same way outline.py already is.
#
# AC-8 / identity note: document_api has no SCI gate anywhere today (grepped
# — none of its handlers check for an ENC-SES identity or reject non-SCI
# callers). This handler follows the SAME claims-only _authenticate() pattern
# every other write path in this file uses; it does not add a new gate. The
# governance_hash field is validated for PRESENCE only (see AC-1) — no
# handler in this file checks governance_hash FRESHNESS today either, so
# GOVERNANCE_STALE (registered in the dictionary contract) is not enforced
# here, consistent with the rest of document_api.
# ---------------------------------------------------------------------------

SECTION_IDEMPOTENCY_TTL_SECONDS = 24 * 60 * 60


def _section_actor(claims: Dict[str, Any]) -> str:
    claims = claims or {}
    return str(claims.get("email") or claims.get("sub") or "unknown")


def _section_history_event(
    *,
    event_id: str,
    ts: str,
    actor: str,
    surface: str,
    op: str,
    anchor: Dict[str, Any],
    before_hash: str,
    after_hash: str,
    before_version: int,
    after_version: int,
    patch_bytes: Optional[int],
    document_bytes: int,
    caused_by: Optional[str],
    idempotency_key: Optional[str],
    rejection_code: Optional[str] = None,
    fields_changed: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """document.history_event shape (ENC-TSK-P82 dictionary contract).

    ENC-TSK-P72: added `fields_changed` (AC-1, non-body metadata-only patches)
    as an optional kwarg so this stays the single generic event-builder used
    by every write path (put, patch, append_content, patch_section,
    metadata-only patch) — existing ENC-TSK-P71 callers that don't pass it
    keep getting [] exactly as before.
    """
    return {
        "event_id": event_id,
        "ts": ts,
        "actor": actor,
        "surface": surface,
        "op": op,
        "rejection_code": rejection_code,
        "anchor": anchor,
        "before_hash": before_hash,
        "after_hash": after_hash,
        "before_version": before_version,
        "after_version": after_version,
        "patch_bytes": patch_bytes,
        "document_bytes": document_bytes,
        "fields_changed": list(fields_changed) if fields_changed else [],
        "caused_by": caused_by,
        "idempotency_key": idempotency_key,
    }


def _ddb_value_from_python(value: Any) -> Dict[str, Any]:
    """Serialize a plain Python value to a DynamoDB typed attribute value.
    Small local helper — only used for the history-event map appended by
    _handle_patch_section, so it only needs to cover that shape's types."""
    if value is None:
        return {"NULL": True}
    if isinstance(value, bool):
        return {"BOOL": value}
    if isinstance(value, int):
        return {"N": str(value)}
    if isinstance(value, dict):
        return {"M": {k: _ddb_value_from_python(v) for k, v in value.items()}}
    if isinstance(value, (list, tuple)):
        return {"L": [_ddb_value_from_python(v) for v in value]}
    return {"S": str(value)}


# ---------------------------------------------------------------------------
# ENC-TSK-P72 (FR-B2-1..10): operation log / rejected-event recording / history
# sidecar / S3 body versioning / documents.history & documents.diff reads.
# Generalizes the ENC-TSK-P71 in-UpdateItem history-append pattern (above) to
# every write path (put, patch, append_content, patch_section, metadata-only
# patch) and adds the AC-2 rejected-event, AC-3 sidecar rollover, AC-6
# at_version/at_event reconstruction, and AC-7 version_seq/feed_scope
# stamping. See document.history_event / document.body_versioning in
# governance_data_dictionary.json for the field contract.
# ---------------------------------------------------------------------------

HISTORY_INLINE_CAP = 200
HISTORY_ROLLOVER_BATCH = 100
FEED_SCOPE = "global"
DIFF_MAX_BYTES = 200_000
_VERSION_SEQ_COUNTER_DOCUMENT_ID = "__COUNTER__VERSION_SEQ__"


def _history_sidecar_key(project_id: str, document_id: str) -> str:
    """document.body_versioning.history_sidecar: agent-documents/{project_id}/{document_id}.history.jsonl"""
    return f"{S3_PREFIX}/{project_id}/{document_id}.history.jsonl"


def _ddb_to_python(value: Any) -> Any:
    """Inverse of _ddb_value_from_python — deserializes a DynamoDB typed
    attribute value back to a plain Python value. Only needs to cover the
    M/L/S/N/BOOL/NULL shapes _ddb_value_from_python emits."""
    if not isinstance(value, dict):
        return value
    if "NULL" in value:
        return None
    if "BOOL" in value:
        return bool(value["BOOL"])
    if "N" in value:
        raw = value["N"]
        try:
            return int(raw)
        except (TypeError, ValueError):
            return float(raw)
    if "S" in value:
        return value["S"]
    if "M" in value:
        return {k: _ddb_to_python(v) for k, v in value["M"].items()}
    if "L" in value:
        return [_ddb_to_python(v) for v in value["L"]]
    return None


def _allocate_document_version_seq() -> int:
    """ENC-TSK-M79 / ENC-TSK-M92 discipline, adapted for DOCUMENTS_TABLE.

    enceladus_shared.version_seq's counter row is keyed on {project_id,
    record_id} — the tracker table's composite key. DOCUMENTS_TABLE's key
    schema is document_id-only (infrastructure/cloudformation/01-data.yaml
    DocumentsTable: KeySchema = [document_id HASH], no record_id attribute),
    so that shape cannot be reused as-is against this table. This vendors an
    equivalent monotonic counter scoped to DOCUMENTS_TABLE, keyed on the
    document_id sentinel below — same atomic if_not_exists+1 pattern, same
    feed_scope constant, so a future feed_query extension that adds a
    matching version-seq GSI on DOCUMENTS_TABLE can read it unchanged.
    """
    ddb = _get_ddb()
    resp = ddb.update_item(
        TableName=DOCUMENTS_TABLE,
        Key={"document_id": {"S": _VERSION_SEQ_COUNTER_DOCUMENT_ID}},
        UpdateExpression=(
            "SET next_num = if_not_exists(next_num, :zero) + :one, "
            "feed_scope = :scope, record_type = :rtype"
        ),
        ExpressionAttributeValues={
            ":zero": {"N": "0"},
            ":one": {"N": "1"},
            ":scope": {"S": FEED_SCOPE},
            ":rtype": {"S": "counter"},
        },
        ReturnValues="UPDATED_NEW",
    )
    attrs = resp.get("Attributes") or {}
    return int(attrs.get("next_num", {"N": "0"})["N"])


def _document_version_seq_update_parts() -> Tuple[List[str], Dict[str, Any]]:
    """AC-7: returns (extra_set_clauses, extra_attr_values) stamping
    version_seq + feed_scope in the SAME UpdateItem as the caller's write."""
    seq = _allocate_document_version_seq()
    clauses = ["version_seq = :p72_vseq", "feed_scope = :p72_fscope"]
    vals: Dict[str, Any] = {":p72_vseq": {"N": str(seq)}, ":p72_fscope": {"S": FEED_SCOPE}}
    if _WA:  # ENC-TSK-S26-0A: correlation_id lands on the item in the same UpdateItem
        _WA["version_seq"] = seq
        if _WA.get("correlation_id"):
            clauses.append("correlation_id = :wa_cid")
            vals[":wa_cid"] = {"S": _WA["correlation_id"]}
        if _WA.get("write_tool"):
            clauses.append("write_tool = :wa_tool")
            vals[":wa_tool"] = {"S": _WA["write_tool"]}
    # ENC-TSK-S28-0E: ack basis + projection marker, same UpdateItem as the write
    clauses.extend(["t_ack = :wa_tack", "projection_status = :wa_pstat", "write_kind = :wa_wkind"])
    vals[":wa_tack"] = {"N": str(_wa_ack_now())}
    vals[":wa_pstat"] = {"S": "pending"}
    vals[":wa_wkind"] = {"S": "governed"}  # ENC-TSK-S47-0B
    return clauses, vals


def _append_history_sidecar(project_id: str, document_id: str, events: List[Dict[str, Any]]) -> None:
    """AC-3: append `events` (plain-python history_event dicts, oldest first)
    as newline-delimited JSON to the S3 sidecar, read-modify-append. Only
    ever called from the rollover path below — the sidecar is append-only,
    per AC-3's "the sidecar is only ever appended by this handler"."""
    s3 = _get_s3()  # raw: kept for the NoSuchKey exception class
    store = _content_store(s3)
    key = _history_sidecar_key(project_id, document_id)
    try:
        resp = store.get_object(key)
        existing_body = resp["Body"].read().decode("utf-8")
    except s3.exceptions.NoSuchKey:
        existing_body = ""
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchKey":
            raise
        existing_body = ""
    new_lines = "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in events)
    store.put_object(
        key, (existing_body + new_lines).encode("utf-8"),
        ContentType="application/x-ndjson",
    )


def _history_append_parts(
    existing_history_attr: List[Dict[str, Any]],
    history_event: Dict[str, Any],
    project_id: str,
    document_id: str,
) -> Tuple[List[str], Dict[str, Any]]:
    """AC-1 / AC-3: returns (extra_set_clauses, extra_attr_values) that append
    `history_event` to the item's inline `history` list within the SAME
    UpdateItem as the caller's body/metadata write, performing the AC-3
    sidecar rollover when the append would exceed HISTORY_INLINE_CAP.

    Deviation from the brief's literal `REMOVE history[0], history[1], ...
    history[99]` mechanism: DynamoDB evaluates a multi-index REMOVE against
    the list sequentially as it shrinks, so an ascending-index REMOVE in one
    UpdateExpression drops the wrong elements once the first removal shifts
    everything after it — a documented DynamoDB gotcha (the fix is descending
    order, which is itself easy to get wrong and awkward to unit-test against
    a mock ddb client that doesn't emulate the shift). This computes the
    resulting list in Python and SETs it wholesale in one atomic clause
    instead — identical net effect (oldest N dropped from the inline list,
    same UpdateItem as the write, oldest flushed to the sidecar first), and
    is straightforward to unit-test exactly.
    """
    new_event_ddb = _ddb_value_from_python(history_event)
    current_len = len(existing_history_attr)
    if current_len + 1 > HISTORY_INLINE_CAP:
        overflow_n = min(HISTORY_ROLLOVER_BATCH, current_len)
        oldest = [_ddb_to_python({"M": e.get("M", {})}) for e in existing_history_attr[:overflow_n]]
        _append_history_sidecar(project_id, document_id, oldest)
        remainder = existing_history_attr[overflow_n:]
        new_list = remainder + [new_event_ddb]
        return (
            [
                "history = :p72_new_history",
                "history_overflow_count = if_not_exists(history_overflow_count, :p72_hoc_zero) + :p72_hoc_inc",
                "history_sidecar_key = :p72_hsk",
            ],
            {
                ":p72_new_history": {"L": new_list},
                ":p72_hoc_zero": {"N": "0"},
                ":p72_hoc_inc": {"N": str(overflow_n)},
                ":p72_hsk": {"S": _history_sidecar_key(project_id, document_id)},
            },
        )
    return (
        ["history = list_append(if_not_exists(history, :p72_empty_history), :p72_new_event)"],
        {":p72_empty_history": {"L": []}, ":p72_new_event": {"L": [new_event_ddb]}},
    )


def _append_rejected_event(
    *,
    document_id: str,
    project_id: str,
    existing_history_attr: List[Dict[str, Any]],
    event_id: str,
    ts: str,
    actor: str,
    surface: str,
    op: str,
    rejection_code: str,
    anchor: Optional[Dict[str, Any]],
    before_hash: str,
    before_version: int,
    document_bytes: int,
    caused_by: Optional[str],
    idempotency_key: Optional[str],
) -> None:
    """AC-2: rejected mutations append a `<op>-rejected` event WITHOUT
    advancing version, via a SEPARATE unconditional UpdateItem that touches
    only history (+ AC-3 rollover fields, + AC-7 version_seq/feed_scope) —
    never version/content_hash. Best-effort: a failure here must never turn a
    legitimate 412/409/404 rejection response into a 500, so exceptions are
    logged and swallowed (same discipline as _mirror_related_items_to_tracker
    / _emit_legacy_write_unguarded_metric elsewhere in this file).
    """
    try:
        rejected_event = _section_history_event(
            event_id=event_id, ts=ts, actor=actor, surface=surface,
            op=f"{op}-rejected", anchor=anchor,
            before_hash=before_hash, after_hash=before_hash,
            before_version=before_version, after_version=before_version,
            patch_bytes=None, document_bytes=document_bytes,
            caused_by=caused_by, idempotency_key=idempotency_key,
            rejection_code=rejection_code,
        )
        set_clauses, values = _history_append_parts(
            existing_history_attr, rejected_event, project_id, document_id,
        )
        vseq_clauses, vseq_values = _document_version_seq_update_parts()
        set_clauses = set_clauses + vseq_clauses
        values = {**values, **vseq_values}
        _get_ddb().update_item(
            TableName=DOCUMENTS_TABLE,
            Key={"document_id": {"S": document_id}},
            UpdateExpression="SET " + ", ".join(set_clauses),
            ExpressionAttributeValues=values,
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "[ENC-TSK-P72] rejected-event append failed (non-fatal): document_id=%s op=%s err=%s",
            document_id, op, exc,
        )


def _load_document_history_events(
    document_id: str, project_id: str, inline_history_attr: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """AC-5: merge sidecar (older) then inline (recent) into one list of
    plain-python history_event dicts, ascending ts (caller may re-sort)."""
    events: List[Dict[str, Any]] = []
    try:
        resp = _content_store().get_object(_history_sidecar_key(project_id, document_id))
        raw = resp["Body"].read().decode("utf-8")
        for line in raw.splitlines():
            line = line.strip()
            if line:
                events.append(json.loads(line))
    except Exception:  # noqa: BLE001 — NoSuchKey (no sidecar yet) or any read failure: no sidecar events.
        pass
    for e in inline_history_attr:
        events.append(_ddb_to_python({"M": e.get("M", {})}))
    return events


def _synthesize_legacy_event(doc: Dict[str, Any]) -> Dict[str, Any]:
    """AC-7: "pre-existing history entries are surfaced by documents.history
    as op=legacy without hashes, earliest first" — a document written before
    ENC-TSK-P72 (or before ENC-TSK-P71 for that matter) has no `history`
    attribute at all. documents.history must not return an empty list for
    such a document, so synthesize one op=legacy placeholder from the item's
    own create/update stamps."""
    return {
        "event_id": f"legacy-{doc.get('document_id')}",
        "ts": str(doc.get("created_at") or doc.get("updated_at") or ""),
        "actor": str(doc.get("created_by") or "unknown"),
        "surface": "unknown",
        "op": "legacy",
        "rejection_code": None,
        "anchor": None,
        "before_hash": None,
        "after_hash": None,
        "before_version": None,
        "after_version": doc.get("version"),
        "patch_bytes": None,
        "document_bytes": doc.get("size_bytes"),
        "fields_changed": [],
        "caused_by": None,
        "idempotency_key": None,
    }


def _version_object_exists(
    project_id: str, document_id: str, version: Optional[int], cache: Dict[int, bool],
) -> bool:
    """AC-5 diff_available: HeadObject on a versions/ snapshot key, memoized
    per-request via `cache` (the brief's "cache per request" note)."""
    if version is None:
        return False
    if version in cache:
        return cache[version]
    try:
        _content_store().head_object(_staging_s3_key(project_id, document_id, version))
        cache[version] = True
    except Exception:  # noqa: BLE001
        cache[version] = False
    return cache[version]


def _handle_document_history(document_id: str, qs: Dict[str, Any]) -> Dict:
    """GET /documents/{document_id}/history (AC-5, ENC-TSK-P91 route)."""
    ddb = _get_ddb()
    try:
        resp = ddb.get_item(
            TableName=DOCUMENTS_TABLE, Key={"document_id": {"S": document_id}}, ConsistentRead=True,
        )
    except Exception as exc:
        logger.error("get_item failed: %s", exc)
        return _error(500, "Database read failed.")
    item = resp.get("Item")
    if not item:
        return _error(404, f"Document not found: {document_id}")

    doc = _deserialize_item(item)
    project_id = str(doc.get("project_id") or "")
    inline_history = item.get("history", {}).get("L", [])
    events = _load_document_history_events(document_id, project_id, inline_history)
    if not events:
        events = [_synthesize_legacy_event(doc)]

    since = qs.get("since")
    until = qs.get("until")
    actor_filter = qs.get("actor")
    op_filter = qs.get("op")
    block_id_filter = qs.get("anchor.block_id") or qs.get("anchor_block_id")

    def _keep(e: Dict[str, Any]) -> bool:
        ts = str(e.get("ts") or "")
        if since and ts < str(since):
            return False
        if until and ts > str(until):
            return False
        if actor_filter and e.get("actor") != actor_filter:
            return False
        if op_filter and e.get("op") != op_filter:
            return False
        if block_id_filter:
            anchor = e.get("anchor") or {}
            if not isinstance(anchor, dict) or anchor.get("block_id") != block_id_filter:
                return False
        return True

    filtered = [e for e in events if _keep(e)]
    filtered.sort(key=lambda e: str(e.get("ts") or ""))

    try:
        page_size = int(qs.get("page_size") or 50)
    except (TypeError, ValueError):
        page_size = 50
    page_size = max(1, min(page_size, HISTORY_INLINE_CAP))

    offset = 0
    cursor = qs.get("cursor")
    if cursor:
        try:
            offset = max(0, int(json.loads(base64.b64decode(cursor).decode("utf-8")).get("offset", 0)))
        except Exception:  # noqa: BLE001
            offset = 0

    page = filtered[offset: offset + page_size]
    next_offset = offset + page_size
    next_cursor = None
    if next_offset < len(filtered):
        next_cursor = base64.b64encode(json.dumps({"offset": next_offset}).encode("utf-8")).decode("ascii")

    exists_cache: Dict[int, bool] = {}
    out_events = []
    for e in page:
        e = dict(e)
        e["diff_available"] = bool(
            _version_object_exists(project_id, document_id, e.get("before_version"), exists_cache)
            and _version_object_exists(project_id, document_id, e.get("after_version"), exists_cache)
        )
        out_events.append(e)

    return _response(200, {
        "success": True,
        "document_id": document_id,
        "events": out_events,
        "total_matched": len(filtered),
        "next_cursor": next_cursor,
    })


def _handle_document_diff(document_id: str, qs: Dict[str, Any]) -> Dict:
    """GET /documents/{document_id}/diff?from=&to= (AC-5, ENC-TSK-P91 route)."""
    try:
        from_version = int(qs.get("from"))
        to_version = int(qs.get("to"))
    except (TypeError, ValueError):
        return _error(400, "Query parameters 'from' and 'to' must be integers.", code="INVALID_INPUT")

    ddb = _get_ddb()
    try:
        resp = ddb.get_item(
            TableName=DOCUMENTS_TABLE, Key={"document_id": {"S": document_id}}, ConsistentRead=True,
        )
    except Exception as exc:
        logger.error("get_item failed: %s", exc)
        return _error(500, "Database read failed.")
    item = resp.get("Item")
    if not item:
        return _error(404, f"Document not found: {document_id}")
    project_id = item.get("project_id", {}).get("S", "")

    store = _content_store()

    def _load_version(v: int) -> Optional[str]:
        try:
            r = store.get_object(_staging_s3_key(project_id, document_id, v))
            return r["Body"].read().decode("utf-8")
        except Exception:  # noqa: BLE001
            return None

    from_content = _load_version(from_version)
    to_content = _load_version(to_version)
    missing = [v for v, c in ((from_version, from_content), (to_version, to_content)) if c is None]
    if missing:
        return _error(
            404, f"Version object(s) not found: {missing}", code="VERSION_NOT_FOUND",
            document_id=document_id, missing_versions=missing,
        )

    from_hash = hashlib.sha256(from_content.encode("utf-8")).hexdigest()
    to_hash = hashlib.sha256(to_content.encode("utf-8")).hexdigest()
    diff_text = sections_mod.unified_diff_for_patch(from_content, to_content)
    truncated = False
    if len(diff_text.encode("utf-8")) > DIFF_MAX_BYTES:
        diff_text = diff_text.encode("utf-8")[:DIFF_MAX_BYTES].decode("utf-8", errors="ignore")
        truncated = True

    return _response(200, {
        "success": True,
        "document_id": document_id,
        "from_version": from_version,
        "to_version": to_version,
        "from_hash": from_hash,
        "to_hash": to_hash,
        "diff": diff_text,
        "truncated": truncated,
    })


def _get_document_at_version(
    document_id: str,
    doc: Dict[str, Any],
    item_typed: Dict[str, Any],
    at_version_raw: Optional[str],
    at_event_raw: Optional[str],
) -> Dict:
    """AC-6: documents.get?at_version=&at_event= — reconstruct the body from
    the S3 version object, verifying content_hash against the recording
    event's after_hash. Mismatch => 500 INTEGRITY_VIOLATION + CloudWatch
    metric (AC-4 says version objects are never overwritten, so this should
    be unreachable in practice; the check exists to catch that invariant
    breaking rather than silently serving corrupt content)."""
    project_id = str(doc.get("project_id") or "")
    inline_history = item_typed.get("history", {}).get("L", [])
    events = _load_document_history_events(document_id, project_id, inline_history)

    target_event: Optional[Dict[str, Any]] = None
    target_version: Optional[int] = None
    if at_event_raw:
        for e in events:
            if e.get("event_id") == at_event_raw:
                target_event = e
                break
        if target_event is None:
            return _error(
                404, f"No history event '{at_event_raw}' for document {document_id}.",
                code="EVENT_NOT_FOUND", document_id=document_id,
            )
        target_version = target_event.get("after_version")
    else:
        try:
            target_version = int(at_version_raw)
        except (TypeError, ValueError):
            return _error(400, "'at_version' must be an integer.", code="INVALID_INPUT")
        for e in events:
            if e.get("after_version") == target_version:
                target_event = e
                break

    if target_version is None:
        return _error(
            400, "Could not resolve a version from the given at_version/at_event.",
            code="INVALID_INPUT", document_id=document_id,
        )

    key = _staging_s3_key(project_id, document_id, target_version)
    try:
        resp = _content_store().get_object(key)
        content = resp["Body"].read().decode("utf-8")
    except Exception as exc:  # noqa: BLE001
        logger.warning("[ENC-TSK-P72] version object read failed: key=%s err=%s", key, exc)
        return _error(
            404, f"Version {target_version} not found for document {document_id}.",
            code="VERSION_NOT_FOUND", document_id=document_id, version=target_version,
        )

    actual_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
    expected_hash = target_event.get("after_hash") if target_event else None
    if expected_hash and actual_hash != expected_hash:
        try:
            _get_cloudwatch().put_metric_data(
                Namespace="Enceladus/Docstore",
                MetricData=[{
                    "MetricName": "IntegrityViolation",
                    "Dimensions": [{"Name": "DocumentId", "Value": document_id}],
                    "Value": 1,
                    "Unit": "Count",
                }],
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("[ENC-TSK-P72] IntegrityViolation metric emit failed (non-fatal): %s", exc)
        return _error(
            500,
            f"Integrity check failed for document {document_id} at version {target_version}.",
            code="INTEGRITY_VIOLATION",
            document_id=document_id, version=target_version,
            expected_hash=expected_hash, actual_hash=actual_hash,
        )

    doc_out = dict(doc)
    doc_out["content"] = content
    doc_out["version"] = target_version
    doc_out["content_hash"] = actual_hash
    doc_out["reconstructed"] = True
    payload = {"success": True, "document": doc_out, **doc_out}
    return _response(200, payload)


def _handle_patch_section(event: Dict, claims: Dict, document_id: str) -> Dict:
    """POST /documents/{document_id}/sections (ENC-TSK-P71, FR-B1-13..25)."""
    try:
        body_raw = event.get("body") or "{}"
        if event.get("isBase64Encoded"):
            body_raw = base64.b64decode(body_raw).decode("utf-8")
        req = json.loads(body_raw)
    except (ValueError, TypeError):
        return _error(400, "Invalid JSON body.")
    if not isinstance(req, dict):
        return _error(400, "Invalid JSON body.")

    # --- AC-1: request-shape validation (cheap, no DB access yet) ---------
    op = req.get("op")
    if op not in sections_mod.VALID_OPS:
        return _error(
            400,
            f"Field 'op' must be one of {sorted(sections_mod.VALID_OPS)}.",
            code="INVALID_INPUT",
            received=op,
        )

    anchor = req.get("anchor")
    if not isinstance(anchor, dict) or not (anchor.get("block_id") or anchor.get("heading_path")):
        return _error(
            400,
            "Field 'anchor' is required and must supply block_id or heading_path.",
            code="ANCHOR_INVALID",
        )

    section_body = req.get("body")
    body_err = sections_mod.validate_op_and_body(op, section_body)
    if body_err:
        code, message = body_err
        return _error(400, message, code=code)

    if section_body:
        received_body_bytes = len(section_body.encode("utf-8"))
        if received_body_bytes > sections_mod.MAX_BODY_BYTES:
            return _error(
                413,
                f"body exceeds {sections_mod.MAX_BODY_BYTES} bytes.",
                code="BODY_TOO_LARGE",
                limit_bytes=sections_mod.MAX_BODY_BYTES,
                received_bytes=received_body_bytes,
            )

    if not str(req.get("governance_hash") or "").strip():
        return _error(400, "Field 'governance_hash' is required.", code="INVALID_INPUT")

    include_heading = bool(req.get("include_heading", False))
    rebase_headings_flag = bool(req.get("rebase_headings", True))
    idempotency_key = req.get("idempotency_key")
    caused_by = req.get("caused_by")
    dry_run = bool(req.get("dry_run", False))

    # --- AC-1 / AC-6: if_match is REQUIRED and hash-only for patch_section
    # (unlike the whole-document PATCH path's optional if_match, which also
    # accepts the ENC-TSK-L47 version-counter form). --------------------
    precondition_raw = _extract_precondition(event, req)
    if precondition_raw is None:
        return _error(
            428,
            "if_match is required for patch_section — there is no unconditional mode.",
            code="PRECONDITION_REQUIRED",
            document_id=document_id,
        )
    if _classify_precondition(precondition_raw) != "hash":
        return _error(
            400,
            (
                f"Malformed if_match '{precondition_raw}': patch_section requires a "
                "64-hex sha256 content_hash (the version-counter form is not accepted here)."
            ),
            code="PRECONDITION_MALFORMED",
            document_id=document_id,
            received=precondition_raw,
        )

    ddb = _get_ddb()
    try:
        resp = ddb.get_item(
            TableName=DOCUMENTS_TABLE,
            Key={"document_id": {"S": document_id}},
            ConsistentRead=True,
        )
    except Exception as exc:
        logger.error("get_item failed: %s", exc)
        return _error(500, "Database read failed.")

    existing = resp.get("Item")
    if not existing:
        return _error(404, f"Document not found: {document_id}")

    existing_plain = _deserialize_item(existing)
    project_id = str(existing_plain.get("project_id") or "")
    current_version = int(existing_plain.get("version") or 0)
    current_content_hash = str(existing_plain.get("content_hash") or "")
    now = _now_z()

    # --- AC-6: idempotency replay, checked BEFORE the content-hash
    # precondition — a retry necessarily carries the PRE-mutation if_match,
    # which no longer equals current_content_hash once the first call has
    # already landed. ------------------------------------------------------
    idem_map_raw = (existing.get("section_idempotency") or {}).get("M", {})
    if idempotency_key:
        stored = (idem_map_raw.get(str(idempotency_key)) or {}).get("M")
        if stored:
            stored_if_match = (stored.get("if_match") or {}).get("S")
            try:
                expires_at = int((stored.get("expires_at") or {}).get("N", "0"))
            except (TypeError, ValueError):
                expires_at = 0
            if stored_if_match == precondition_raw and expires_at > int(time.time()):
                try:
                    replay_payload = json.loads((stored.get("response_json") or {}).get("S", "{}"))
                except (ValueError, TypeError):
                    replay_payload = {}
                replay_payload["replayed"] = True
                replay_payload["code"] = "IDEMPOTENT_REPLAY"
                return _response(200, replay_payload)

    if precondition_raw != current_content_hash:
        _append_rejected_event(
            document_id=document_id, project_id=project_id,
            existing_history_attr=existing.get("history", {}).get("L", []),
            event_id=sections_mod.generate_ulid(), ts=now,
            actor=_section_actor(claims), surface=_derive_write_surface(event, claims),
            op=op, rejection_code="CONTENT_HASH_MISMATCH", anchor=anchor,
            before_hash=current_content_hash, before_version=current_version,
            document_bytes=int(existing_plain.get("size_bytes") or 0),
            caused_by=caused_by, idempotency_key=idempotency_key,
        )
        _emit_patch_section_outcome_metric(
            project_id, _derive_write_surface(event, claims), "PatchSectionRejected412",
        )
        return _error(
            412,
            (
                f"Content-hash precondition mismatch: client expected hash "
                f"'{precondition_raw}', server is at '{current_content_hash}'."
            ),
            code="CONTENT_HASH_MISMATCH",
            document_id=document_id,
            expected_hash=precondition_raw,
            current_hash=current_content_hash,
            current_version=current_version,
            updated_at=str(existing_plain.get("updated_at") or ""),
            recommended_next_actions=["re-read digest via documents.manifest and retry"],
        )

    # ENC-TSK-P71: use compute_outline_with_spans (not the persisted plain
    # `outline` attribute / _resolve_outline) — apply_patch() needs each
    # entry's header_start_ln/header_end_ln to locate the heading construct
    # in `content`, and this handler is about to mutate the body anyway, so
    # recomputing fresh from the just-fetched content is also the safest
    # choice (no risk of drift against a stale persisted outline).
    content = _get_content(
        project_id, document_id,
        stored_s3_key=existing_plain.get("s3_key"),
        stored_s3_bucket=existing_plain.get("s3_bucket"),
    )
    if content is None:
        return _error(500, "Failed to load document content.")
    outline_entries = outline_mod.compute_outline_with_spans(content)

    # --- AC-2: anchor resolution ------------------------------------------
    try:
        resolved_entry = sections_mod.resolve_anchor(outline_entries, anchor)
    except sections_mod.AnchorError as exc:
        details = dict(exc.details)
        if "outline" in details:
            # Strip the P71-internal span fields before they leak into the
            # ANCHOR_NOT_FOUND response's `outline` (must match the public
            # document.digest.outline shape).
            details["outline"] = [
                {k: v for k, v in e.items() if k not in ("header_start_ln", "header_end_ln")}
                for e in details["outline"]
            ]
        # ENC-TSK-P72 AC-2: ANCHOR_NOT_FOUND (404) / ANCHOR_AMBIGUOUS (409) are
        # both rejected mutations per the AC-2 code list.
        _append_rejected_event(
            document_id=document_id, project_id=project_id,
            existing_history_attr=existing.get("history", {}).get("L", []),
            event_id=sections_mod.generate_ulid(), ts=now,
            actor=_section_actor(claims), surface=_derive_write_surface(event, claims),
            op=op, rejection_code=exc.code, anchor=anchor,
            before_hash=current_content_hash, before_version=current_version,
            document_bytes=int(existing_plain.get("size_bytes") or 0),
            caused_by=caused_by, idempotency_key=idempotency_key,
        )
        _emit_patch_section_outcome_metric(
            project_id,
            _derive_write_surface(event, claims),
            "AnchorNotFound" if exc.status == 404 else "PatchSectionRejected409",
        )
        return _error(exc.status, exc.message, code=exc.code, document_id=document_id, **details)

    # --- AC-3/AC-4/AC-5: apply the op in memory ----------------------------
    result = sections_mod.apply_patch(
        content, resolved_entry, op, section_body,
        include_heading=include_heading, rebase_headings=rebase_headings_flag,
    )
    new_content = result["content"]
    new_content_bytes = new_content.encode("utf-8")
    new_size = len(new_content_bytes)

    if new_size > MAX_CONTENT_SIZE:
        return _error(
            413,
            f"Patched document would exceed {MAX_CONTENT_SIZE} bytes.",
            code="DOCUMENT_TOO_LARGE",
            limit_bytes=MAX_CONTENT_SIZE,
            would_be_bytes=new_size,
        )

    new_hash = hashlib.sha256(new_content_bytes).hexdigest()
    new_outline_entries = outline_mod.compute_outline(new_content)

    anchor_resolved = {
        "heading_path": resolved_entry.get("heading_path"),
        "level": resolved_entry.get("level"),
        "ordinal": resolved_entry.get("ordinal"),
        "block_id": result["block_id"],
    }

    # --- AC-7: dry_run preview, no write ------------------------------------
    if dry_run:
        payload = {
            "success": True,
            "dry_run": True,
            "document_id": document_id,
            "content_hash": new_hash,
            "size_bytes": new_size,
            "bytes_changed": result["bytes_changed"],
            "anchor_resolved": anchor_resolved,
            "outline": new_outline_entries,
            "diff": sections_mod.unified_diff_for_patch(content, new_content),
        }
        return _response(200, payload)

    # --- AC-6: atomic staged write + conditional UpdateItem ----------------
    next_version = current_version + 1
    event_id = sections_mod.generate_ulid()
    surface = _derive_write_surface(event, claims)
    actor = _section_actor(claims)

    staged_key, _staged_hash, _staged_size = _upload_content_staged(
        project_id, document_id, new_content, next_version,
    )
    canonical_key = _s3_key(project_id, document_id)

    history_event = _section_history_event(
        event_id=event_id, ts=now, actor=actor, surface=surface, op=op,
        anchor=anchor_resolved, before_hash=current_content_hash, after_hash=new_hash,
        before_version=current_version, after_version=next_version,
        patch_bytes=(len(section_body.encode("utf-8")) if section_body else None),
        document_bytes=new_size, caused_by=caused_by, idempotency_key=idempotency_key,
    )

    response_payload: Dict[str, Any] = {
        "success": True,
        "document_id": document_id,
        "version": next_version,
        "content_hash": new_hash,
        "size_bytes": new_size,
        "event_id": event_id,
        "anchor_resolved": anchor_resolved,
        "bytes_changed": result["bytes_changed"],
        "outline": new_outline_entries,
    }

    set_clauses = [
        "content_hash = :hash",
        "size_bytes = :size",
        "s3_key = :s3k",
        "outline = :outline",
        "#ver = #ver + :one",
    ]
    attr_names: Dict[str, str] = {"#ver": "version"}
    attr_values: Dict[str, Any] = {
        ":expected_hash": {"S": current_content_hash},
        ":hash": {"S": new_hash},
        ":size": {"N": str(new_size)},
        ":s3k": {"S": canonical_key},
        ":outline": {"S": json.dumps(new_outline_entries)},
        ":one": {"N": "1"},
    }
    # ENC-TSK-P72 AC-1 / AC-3 / AC-7: same history-append (+ sidecar rollover)
    # + version_seq/feed_scope stamp as _handle_patch, folded into this
    # handler's single conditional UpdateItem.
    _p72_hist_set_clauses, _p72_hist_values = _history_append_parts(
        existing.get("history", {}).get("L", []), history_event, project_id, document_id,
    )
    _p72_vseq_set_clauses, _p72_vseq_values = _document_version_seq_update_parts()
    set_clauses.extend(_p72_hist_set_clauses)
    set_clauses.extend(_p72_vseq_set_clauses)
    attr_values.update(_p72_hist_values)
    attr_values.update(_p72_vseq_values)

    if idempotency_key:
        # AC-6: whole-map rewrite (never a nested `section_idempotency.#key`
        # SET alongside a top-level `section_idempotency = ...` SET in the
        # same UpdateExpression — DynamoDB rejects overlapping document
        # paths). Opportunistically prunes expired (>24h) entries too.
        now_epoch = int(time.time())
        pruned_map: Dict[str, Any] = {}
        for k, v in idem_map_raw.items():
            try:
                exp = int(((v or {}).get("M") or {}).get("expires_at", {}).get("N", "0"))
            except (TypeError, ValueError):
                exp = 0
            if exp > now_epoch:
                pruned_map[k] = v
        pruned_map[str(idempotency_key)] = {
            "M": {
                "if_match": {"S": precondition_raw},
                "response_json": {"S": json.dumps(response_payload)},
                "expires_at": {"N": str(now_epoch + SECTION_IDEMPOTENCY_TTL_SECONDS)},
            }
        }
        set_clauses.append("section_idempotency = :idem_map")
        attr_values[":idem_map"] = {"M": pruned_map}

    update_expr = "SET " + ", ".join(set_clauses)

    try:
        ddb.update_item(
            TableName=DOCUMENTS_TABLE,
            Key={"document_id": {"S": document_id}},
            UpdateExpression=update_expr,
            ConditionExpression="content_hash = :expected_hash",
            ExpressionAttributeNames=attr_names,
            ExpressionAttributeValues=attr_values,
        )
    except ddb.exceptions.ConditionalCheckFailedException:
        # AC-6: a losing racer must not leave its staged S3 object behind,
        # and must never promote it to the canonical key — same discipline
        # as ENC-TSK-P70's whole-document guarded write.
        _delete_s3_object_best_effort(staged_key)
        try:
            _refreshed_resp = ddb.get_item(
                TableName=DOCUMENTS_TABLE, Key={"document_id": {"S": document_id}}, ConsistentRead=True,
            )
            _refreshed_item_typed = _refreshed_resp.get("Item") or existing
            _refreshed = _deserialize_item(_refreshed_item_typed)
        except Exception:  # noqa: BLE001
            _refreshed_item_typed = existing
            _refreshed = existing_plain
        _append_rejected_event(
            document_id=document_id, project_id=project_id,
            existing_history_attr=_refreshed_item_typed.get("history", {}).get("L", []),
            event_id=sections_mod.generate_ulid(), ts=now,
            actor=actor, surface=surface, op=op, rejection_code="CONTENT_HASH_MISMATCH",
            anchor=anchor_resolved,
            before_hash=str(_refreshed.get("content_hash") or ""),
            before_version=int(_refreshed.get("version") or 0),
            document_bytes=int(_refreshed.get("size_bytes") or 0),
            caused_by=caused_by, idempotency_key=idempotency_key,
        )
        return _error(
            412,
            "Content-hash precondition mismatch: document was modified concurrently.",
            code="CONTENT_HASH_MISMATCH",
            document_id=document_id,
            expected_hash=precondition_raw,
            current_hash=str(_refreshed.get("content_hash") or ""),
            current_version=_refreshed.get("version"),
            updated_at=str(_refreshed.get("updated_at") or ""),
            recommended_next_actions=["re-read digest via documents.manifest and retry"],
        )
    except Exception as exc:
        logger.error("update_item failed (patch_section): %s", exc)
        _delete_s3_object_best_effort(staged_key)
        return _error(500, "Database write failed.")

    # AC-6: conditional write succeeded — promote staged content now.
    try:
        _promote_staged_content(staged_key, project_id, document_id)
    except Exception as exc:  # noqa: BLE001
        logger.error(
            "[ENC-TSK-P71] staged content promote failed after successful "
            "conditional update: staging_key=%s document_id=%s err=%s",
            staged_key, document_id, exc,
        )

    logger.info(
        "document section patched: %s op=%s anchor=%s event_id=%s",
        document_id, op, anchor_resolved, event_id,
    )
    _emit_patch_section_outcome_metric(
        project_id, surface, "PatchSectionAccepted",
        patch_bytes=(len(section_body.encode("utf-8")) if section_body else 0),
        document_bytes=new_size,
    )
    return _response(200, response_payload)


# ---------------------------------------------------------------------------
# Search — Query by project, keyword, related_items
# ---------------------------------------------------------------------------


def _handle_search(qs: Dict) -> Dict:
    """Search documents by project, keyword, related_items, title."""
    ddb = _get_ddb()
    project_id = qs.get("project", "").strip()
    keyword = qs.get("keyword", "").strip().lower()
    related = qs.get("related", "").strip()
    title_search = qs.get("title", "").strip().lower()
    status_filter = qs.get("status", "active").strip().lower()

    # Keep primary reference docs current at read-time for PWA document routes.
    if project_id and keyword in {PROJECT_REFERENCE_KEYWORD, GOVERNANCE_KEYWORD}:
        try:
            _sync_primary_reference_documents(project_id, keyword)
        except Exception as exc:
            logger.warning(
                "primary reference sync failed (project=%s keyword=%s): %s",
                project_id,
                keyword,
                exc,
            )

    # Strongly consistent scan to avoid missing just-written docs.
    scan_params: Dict[str, Any] = {"TableName": DOCUMENTS_TABLE, "ConsistentRead": True}
    if project_id:
        scan_params["FilterExpression"] = "project_id = :pid"
        scan_params["ExpressionAttributeValues"] = {":pid": {"S": project_id}}
    items: List[Dict[str, Any]] = []
    try:
        while True:
            resp = ddb.scan(**scan_params)
            items.extend(resp.get("Items", []))
            last_key = resp.get("LastEvaluatedKey")
            if not isinstance(last_key, dict) or not last_key:
                break
            scan_params["ExclusiveStartKey"] = last_key
    except Exception as exc:
        logger.error("search scan failed: %s", exc)
        return _error(500, "Search failed.")

    docs = [_deserialize_item(item) for item in items]

    # Client-side filtering
    if keyword:
        docs = [d for d in docs if keyword in [k.lower() for k in d.get("keywords", [])]]
    if related:
        docs = [d for d in docs if related in d.get("related_items", [])]
    if title_search:
        docs = [d for d in docs if title_search in d.get("title", "").lower()]
    if status_filter:
        docs = [d for d in docs if d.get("status", "active") == status_filter]

    # document_subtype filter (ENC-FTR-061)
    subtype_filter = qs.get("document_subtype", "").strip().lower()
    if subtype_filter:
        docs = [d for d in docs if d.get("document_subtype", "general") == subtype_filter]

    # ENC-FTR-078 AC-17: subtypepattern filter. Canonicalizes input (trim+lowercase).
    # Returns only document_subtype='doc' records with matching canonical subtypepattern.
    subtypepattern_filter = qs.get("subtypepattern", "").strip().lower()
    deprecation: Optional[Dict[str, str]] = None

    def _legacy_pattern_match(d: Dict[str, Any]) -> bool:
        return (
            d.get("document_subtype", "general") == "doc"
            and d.get("subtypepattern", "").strip().lower() == subtypepattern_filter
        )

    if subtypepattern_filter in GRADUATED_SUBTYPEPATTERNS:
        # ENC-FTR-152 AC-7: deprecated read alias for one minor version. With no subtype
        # filter it returns the graduated subtype plus any not-yet-migrated legacy rows, so
        # reads stay whole between deploy and backfill. document_subtype='doc' keeps the raw
        # legacy probe that the census and backfill rely on.
        graduated_to = GRADUATED_SUBTYPEPATTERNS[subtypepattern_filter]
        deprecation = {
            "field": "subtypepattern",
            "value": subtypepattern_filter,
            "replacement": f"document_subtype={graduated_to}",
            "ref": "ENC-FTR-152",
            "removal": "next minor version",
        }
        if subtype_filter == "doc":
            docs = [d for d in docs if _legacy_pattern_match(d)]
        else:
            docs = [
                d for d in docs
                if d.get("document_subtype", "general") == graduated_to or _legacy_pattern_match(d)
            ]
    elif subtypepattern_filter:
        docs = [d for d in docs if _legacy_pattern_match(d)]

    # Don't include content in search results
    for d in docs:
        d.pop("content", None)

    # Default sort: updated_at descending (newest first), matching the
    # default used by feed_query and the document candidate-list endpoint.
    docs.sort(key=lambda d: d.get("updated_at", "") or "", reverse=True)

    payload: Dict[str, Any] = {
        "success": True,
        "documents": docs[:PAGE_SIZE],
        "count": len(docs[:PAGE_SIZE]),
        "total_matches": len(docs),
    }
    if deprecation:
        payload["deprecation"] = deprecation
    return _response(200, payload)


# ---------------------------------------------------------------------------
# Governance push-on-write sync handler (ENC-TSK-729)
# ---------------------------------------------------------------------------


def _handle_governance_sync_push(event: Dict) -> Dict:
    """Handle direct Lambda invocation for governance push-on-write sync (ENC-TSK-729).

    Called by coordination_api after a successful governance_update write to S3.
    Triggers _sync_governance_documents() immediately so the PWA document store
    reflects new governance file content without waiting for an on-demand read.

    Authentication: not required — Lambda invocations are IAM-authenticated by the
    caller (devops-coordination-api-lambda-role). No Cognito token is present.

    Covered governance files (agents.md, agents/*, governance_data_dictionary.json):
      agents/deployment-process-references.md
      agents/agent-schema.json
      agents/agent-manifest.json
      agents/dispatch-heuristics.md
      agents/agents-reference-markdown.md
      agents/agents-reference-guide-numbering.md
      agents/agents-reference-project-tracking.md
    """
    file_name = str(event.get("file_name") or "").strip()
    content_hash = str(event.get("content_hash") or "").strip()
    logger.info(
        "[GOVERNANCE_SYNC_PUSH] Received push-on-write trigger: file=%s content_hash=%s",
        file_name or "(all)",
        content_hash[:12] if content_hash else "",
    )
    try:
        _sync_governance_documents()
        logger.info(
            "[GOVERNANCE_SYNC_PUSH] Sync complete: file=%s", file_name or "(all)"
        )
        return {
            "statusCode": 200,
            "body": json.dumps({"success": True, "synced_file": file_name}),
        }
    except Exception as exc:
        logger.exception("[GOVERNANCE_SYNC_PUSH] Sync failed: %s", exc)
        return {
            "statusCode": 500,
            "body": json.dumps({"success": False, "error": str(exc)}),
        }


# ---------------------------------------------------------------------------
# Path parsing
# ---------------------------------------------------------------------------

def _parse_request(event: Dict) -> Tuple[str, Optional[str], Dict, bool, bool, bool, bool]:
    """Parse method, document_id, query params, and manifest/sections/history/
    diff route flags from event.

    ENC-TSK-P69: the 4th element (`is_manifest`) is True for
    GET /documents/{documentId}/manifest — checked before the bare-ID
    fallback regex so the "manifest" path segment is never mistaken for
    part of the document_id itself.

    ENC-TSK-P71: the 5th element (`is_sections`) is True for
    POST /documents/{documentId}/sections, same reasoning — the "sections"
    path segment must never be mistaken for part of the document_id.

    ENC-TSK-P72: the 6th/7th elements (`is_history` / `is_diff`) are True for
    GET /documents/{documentId}/history and GET /documents/{documentId}/diff
    (ENC-TSK-P91 routes that reach this Lambda but, before this task, fell
    through to the bare document GET handler and 400'd) — same reasoning.
    """
    method = (
        (event.get("requestContext") or {}).get("http", {}).get("method")
        or event.get("httpMethod", "")
    )
    raw_path = event.get("rawPath") or event.get("path", "")
    path_params = event.get("pathParameters") or {}

    document_id = (
        path_params.get("documentId")
        or path_params.get("document_id")
        or None
    )
    is_manifest = False
    is_sections = False
    is_history = False
    is_diff = False

    if not document_id:
        # Handle arbitrary API mappings/stage prefixes by matching the tail.
        manifest_match = re.search(
            r"/documents/(?P<documentId>[A-Za-z0-9_-]+)/manifest/?$", raw_path,
        )
        sections_match = re.search(
            r"/documents/(?P<documentId>[A-Za-z0-9_-]+)/sections/?$", raw_path,
        )
        history_match = re.search(
            r"/documents/(?P<documentId>[A-Za-z0-9_-]+)/history/?$", raw_path,
        )
        diff_match = re.search(
            r"/documents/(?P<documentId>[A-Za-z0-9_-]+)/diff/?$", raw_path,
        )
        if manifest_match:
            document_id = manifest_match.group("documentId")
            is_manifest = True
        elif sections_match:
            document_id = sections_match.group("documentId")
            is_sections = True
        elif history_match:
            document_id = history_match.group("documentId")
            is_history = True
        elif diff_match:
            document_id = diff_match.group("documentId")
            is_diff = True
        else:
            match = re.search(r"/documents/(?P<documentId>[A-Za-z0-9_-]+)/?$", raw_path)
            if match:
                document_id = match.group("documentId")
            elif re.search(r"/documents/search/?$", raw_path):
                document_id = "search"
    else:
        is_manifest = bool(re.search(r"/manifest/?$", raw_path))
        is_sections = bool(re.search(r"/sections/?$", raw_path))
        is_history = bool(re.search(r"/history/?$", raw_path))
        is_diff = bool(re.search(r"/diff/?$", raw_path))

    qs = event.get("queryStringParameters") or {}
    logger.info(
        "request parse: method=%s raw_path=%s document_id=%s qs_keys=%s is_manifest=%s "
        "is_sections=%s is_history=%s is_diff=%s",
        method, raw_path, document_id, sorted(qs.keys()), is_manifest, is_sections,
        is_history, is_diff,
    )
    return method, document_id, qs, is_manifest, is_sections, is_history, is_diff


# ---------------------------------------------------------------------------
# Handler
# ---------------------------------------------------------------------------


def _lambda_handler_inner(event: Dict, context: Any) -> Dict:
    # ENC-TSK-729: internal push-on-write trigger from coordination_api (direct Lambda invocation,
    # no HTTP context). Must be checked before _parse_request which expects an HTTP event.
    if event.get("_governance_sync_push"):
        return _handle_governance_sync_push(event)

    method, document_id, qs, is_manifest, is_sections, is_history, is_diff = _parse_request(event)

    # CORS preflight
    if method == "OPTIONS":
        return {"statusCode": 204, "headers": _cors_headers(), "body": ""}

    # Authenticate
    required_scopes = ["documents:read"] if method == "GET" else ["documents:write"]
    claims, auth_err = _authenticate(event, required_scopes)
    if auth_err:
        return auth_err

    # Route
    if method == "PUT":
        return _handle_put(event, claims)
    elif method == "POST":
        # ENC-TSK-P71: POST /documents/{documentId}/sections — heading-anchored
        # section patch. Any other POST keeps the pre-existing "create" route.
        if is_sections:
            if not document_id:
                return _error(400, "POST .../sections requires a document ID in the path.")
            return _handle_patch_section(event, claims, document_id)
        return _handle_put(event, claims)
    elif method == "GET":
        return _handle_get(
            event, claims, document_id,
            is_manifest=is_manifest, is_history=is_history, is_diff=is_diff,
        )
    elif method == "PATCH":
        if not document_id:
            return _error(400, "PATCH requires a document ID in the path.")
        return _handle_patch(event, claims, document_id)
    else:
        return _error(405, f"Method {method} not allowed.")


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


def _wa_caller_environment() -> str:
    env = os.environ.get("ENVIRONMENT_SUFFIX") or os.environ.get("ENV_SUFFIX") or os.environ.get("ENVIRONMENT") or ""
    if env:
        return env.strip().lstrip("-").lower()
    return "gamma" if "gamma" in os.environ.get("AWS_LAMBDA_FUNCTION_NAME", "").lower() else "prod"


def lambda_handler(event: Dict, context: Any) -> Dict:
    """ENC-TSK-S26-0A wrapper: one [WRITE-AUDIT] line per mutating request, correlation_id accepted."""
    method = ""
    if isinstance(event, dict) and not event.get("_governance_sync_push"):
        method = str(
            (event.get("requestContext") or {}).get("http", {}).get("method") or event.get("httpMethod", "")
        ).upper()
    if method not in ("POST", "PUT", "PATCH"):
        return _lambda_handler_inner(event, context)
    _wa_begin(event, context, "document_api")
    segs = (event.get("rawPath") or event.get("path", "")).rstrip("/").split("/")
    doc_id = ""
    if segs[-1] == "sections":
        tool, doc_id = "documents.patch_section", (segs[-2] if len(segs) > 1 else "")
    elif method == "PATCH":
        tool, doc_id = "documents.patch", segs[-1]
    else:
        tool = "documents.put"
    _WA["write_tool"] = tool  # stamped on the item beside correlation_id
    status = 500
    resp: Any = None
    try:
        # ENC-TSK-S28-0F: never treat a direct invoke as pre-validated.
        resp = _verify_governance_hash(_body_governance_hash(event)) or _lambda_handler_inner(event, context)
        status = int((resp or {}).get("statusCode", 200))
        return _wa_inject_ack(resp)
    finally:
        if _WA and tool == "documents.put":  # ENC-TSK-E73 fields (attempt_outcome is on every line)
            _WA["extra"]["caller_environment"] = _wa_caller_environment()
            try:
                _WA["extra"]["content_hash"] = json.loads((resp or {}).get("body") or "{}").get("content_hash")
            except Exception:  # noqa: BLE001
                _WA["extra"]["content_hash"] = None
        _wa_emit(tool, _WA.get("project_id") or "", doc_id or (_wa_find_id(resp) if resp else ""), status)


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
    for getter in (_get_ddb, _get_s3, _get_cloudwatch):
        try:
            getter()
        except Exception:  # noqa: BLE001 - warm-up is best-effort; the lazy getter retries on first use
            pass


_warm_clients()


_WA_INIT_MS = int((time.perf_counter() - _WA_T0) * 1000)
