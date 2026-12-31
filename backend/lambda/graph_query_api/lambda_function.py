"""devops-graph-query-api Lambda -- Graph search API for tracker record relationships.

Serves GET /api/v1/tracker/graphsearch via API Gateway v2 proxy integration.
Queries Neo4j AuraDB Free graph index populated by graph_sync Lambda.

Search types:
  - traversal: Walk CHILD_OF hierarchy from a record_id
  - neighbors: All nodes within N hops via any edge type
  - path: Shortest path between two record_ids
  - keyword: Full-text title match + immediate neighbors
  - hybrid:   ENC-TSK-B92 Phase 1 three-signal hybrid scoring
              (vector cosine via HNSW + graph PPR/fallback + keyword) combined
              with Reciprocal Rank Fusion (k=60). Backward-compat fallback
              when embeddings are sparse or GDS unavailable.

Auth: Cognito JWT cookie OR X-Coordination-Internal-Key header.

Environment variables:
  NEO4J_SECRET_NAME           Secrets Manager secret ID
  SECRETS_REGION              AWS region for Secrets Manager (default: us-west-2)
  COGNITO_USER_POOL_ID        Cognito user pool ID
  COGNITO_CLIENT_ID           Cognito client ID
  CORS_ORIGIN                 CORS allowed origin (default: https://enceladus.jreese.net)
  COORDINATION_INTERNAL_API_KEY  Internal API key for service-to-service auth
  OPENSEARCH_ENDPOINT            Gamma OpenSearch HTTPS URL (ENC-TSK-L43)
  OPENSEARCH_READ_ALIAS          Read alias (records_read)
  OPENSEARCH_SECRET_NAME         Secrets Manager secret for query user
  OPENSEARCH_USERNAME            OpenSearch security-plugin username (query)
  BEDROCK_REGION              AWS region for Bedrock (default: us-west-2)
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import hashlib
import json
import logging
import os
import queue
import threading
import time
import uuid
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qs

import corroboration
import graph_repo as _graph_repo  # ENC-TSK-T83-0A: the one graph adapter factory
import keyword_scorer as _keyword_scorer  # ENC-TSK-T83-0I: in-process BM25F for engines without fulltext
import dedup_convergence
import energy_function
import inproc_ppr
import opensearch_keyword

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

# ENC-FTR-095 / ENC-TSK-I90: sheaf Laplacian H1 inconsistency detection. The
# module is co-located in this Lambda package (no .build_extras entry needed) and
# is pure-Python (no numpy/scipy), so the import is unconditional but guarded so a
# packaging slip degrades the one search_type rather than the whole function.
try:  # pragma: no cover - import guard
    import sheaf_cohomology as _sheaf_cohomology
except Exception:  # pragma: no cover - import guard
    _sheaf_cohomology = None
    logger.warning("[WARNING] sheaf_cohomology module unavailable — sheaf_cohomology search_type disabled")

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

NEO4J_SECRET_NAME = os.environ.get("NEO4J_SECRET_NAME", "enceladus/neo4j/auradb-credentials")
SECRETS_REGION = os.environ.get("SECRETS_REGION", "us-west-2")
CORS_ORIGIN = os.environ.get("CORS_ORIGIN", "https://enceladus.jreese.net")
COORDINATION_INTERNAL_API_KEY = os.environ.get("COORDINATION_INTERNAL_API_KEY", "")
COORDINATION_INTERNAL_API_KEY_PREVIOUS = os.environ.get("COORDINATION_INTERNAL_API_KEY_PREVIOUS", "")

MAX_DEPTH = 5
MAX_RESULTS = 100
# ENC-TSK-V41-0A, function-backed engine only. A walk of this depth or more is marked heavy (the graph function bounds how many run at
# once), and a neighbors walk with no edge_types filter is refused above UNFILTERED_MAX_DEPTH: it expands most of the graph and ends
# at the engine's time limit after holding a query thread for 10 s.
HEAVY_DEPTH = 3
UNFILTERED_MAX_DEPTH = 3
QUERY_TIMEOUT_SECONDS = 10

VALID_SEARCH_TYPES = {"adjacency", "dedup_convergence", "hybrid", "keyword", "laplacian", "neighbors", "path", "sheaf_cohomology", "traversal"}

# ENC-TSK-I88 (ENC-FTR-085 comp-percolation-monitor): bounded page sizes for the
# read-only adjacency export consumed by the nightly percolation Lambda. Mirrors
# the vector_read pagination discipline — large corpora stream across several
# calls so a single response never exceeds the API Gateway payload cap.
ADJACENCY_DEFAULT_LIMIT = 5000
ADJACENCY_MAX_LIMIT = 20000

# ---------------------------------------------------------------------------
# ENC-FTR-089 / ENC-TSK-I89 — tracker.embeddings_for raw-embedding egress
# ---------------------------------------------------------------------------
# Research-only egress of the stored Amazon Titan Text Embeddings V2 vectors
# (256-dim, L2-normalized) that graph_sync/embedding.py writes onto record
# nodes under the `embedding` property. This is an IAM-scoped read: it exposes
# raw model vectors, so it is gated to the internal service key and admin-tier
# (io-dev-admin) Cognito tokens only — standard/elevated/observe agent tokens
# are rejected with 403. It introduces NO new edge types or graph nodes and
# does not touch graph_sync (OGTM AC-4): it reads the existing Titan V2
# vectors in place. Callers stack the returned vectors into an (N x 256)
# matrix and compute np.mean(matrix, axis=0) as a demand-centroid / Fréchet
# barycenter approximation (FTR-084 / FTR-087).
EMBEDDING_EGRESS_SEARCH_TYPE = "embeddings_for"
EMBEDDING_EGRESS_DIMENSIONS = 256
EMBEDDING_EGRESS_MODEL_ID = "amazon.titan-embed-text-v2:0"
MAX_EMBEDDING_EGRESS_RECORD_IDS = 100

# Admin-tier authorization tokens. `enc:agent_tier` is the governed claim the
# ENC-FTR-074 pre-token Lambda stamps onto M2M access tokens (admin > elevated
# > standard > observe); `io-dev-admin` is the product-lead Cognito group on
# human/admin identities. Either one (or the internal service key) authorizes
# raw-embedding egress.
_EGRESS_ADMIN_AGENT_TIER = "admin"
_EGRESS_ADMIN_COGNITO_GROUP = "io-dev-admin"

# ENC-TSK-I81 / ENC-FTR-088: graph_laplacian read action bounds.
# A vertex-set query resolves an induced subgraph whose (sparse) Laplacian
# spectrum is computed via scipy.sparse.linalg.eigsh. Cap the vertex count so a
# pathological query can never build an O(n^2) dense fallback large enough to
# blow the 180s SLO / Lambda memory; eigsh on the CSR operator stays cheap well
# past this bound but the dense small-n fallback must not.
LAPLACIAN_MAX_VERTICES = 500
LAPLACIAN_DEFAULT_K = 3

# ---------------------------------------------------------------------------
# ENC-TSK-B92 Phase 1 hybrid retrieval constants
# ---------------------------------------------------------------------------

# Reciprocal Rank Fusion exponent offset (per ENC-TSK-B62 description).
# score = Σ 1 / (RRF_K + rank_i) over signals where the record appears.
RRF_K = 60

# Per-signal top-N depth to consider when fusing ranks.
HYBRID_SIGNAL_TOP_N = 25

# Per-relationship-type weights for the graph PPR / fallback signal.
# Order per LSN-029 / B93: IMPLEMENTS > ADDRESSES > RELATED_TO > LEARNED_FROM
# > CHILD_OF > PLAN_CONTAINS > BELONGS_TO. Weights are multiplicative on the
# PPR edge contribution and identical across fallback edge-walk scoring.
GRAPH_EDGE_WEIGHTS: Dict[str, float] = {
    "IMPLEMENTS": 1.00,
    "ADDRESSES": 0.90,
    "INVESTIGATES": 0.85,
    "INVESTIGATED_BY": 0.85,
    "RELATED_TO": 0.75,
    "LEARNED_FROM": 0.70,
    "HANDS_OFF": 0.65,
    "CHILD_OF": 0.60,
    "PLAN_CONTAINS": 0.55,
    "TRACKS_WAVE_OF": 0.50,
    "HAS_WAVE_DOC": 0.50,
    "BELONGS_TO": 0.30,
}
GRAPH_FALLBACK_DEFAULT_WEIGHT = 0.40

# Per-label HNSW index name template (matches B90 migration 001).
LABEL_VECTOR_INDEXES: Dict[str, str] = {
    label: name for (label, _prop), name in _graph_repo.VECTOR_INDEXES.items()
}  # ENC-TSK-T83 amendment A3: the one mapping lives in graph_repo.VECTOR_INDEXES

# FSRS-6 retrieval-invisible threshold for Lesson records (B62 scope item #4).
# Lessons with stability S < T3 are suppressed from default context unless the
# caller passes include_below_threshold=true. The canonical FSRS-6 field name
# is "stability"; fallback to resonance_score when stability is absent
# (pre-FSRS-6 lesson records), matching the ENC-LSN-029 scoring convention.
FSRS_T3_THRESHOLD = 0.7

# Graph damping factor per LSN-029 implementation contract.
PPR_DAMPING_FACTOR = 0.85
PPR_MAX_ITERATIONS = 25

# ENC-TSK-S13 (PLN-103 W2.1 / N12): graph-signal engine selector. 'inproc_ppr'
# scores anchors with Andersen-Chung-Lang push over a cached edge-list projection
# (inproc_ppr.py); 'cypher_fallback' keeps the Neo4j weighted-hop walk. Resolved
# per call: GRAPH_SIGNAL_MODE env wins, else the code default is keyed on the
# environment (gamma Lambda names end '-gamma' -> inproc_ppr; prod -> cypher_fallback).
_GRAPH_SIGNAL_MODES = ("inproc_ppr", "cypher_fallback")
PPR_ALPHA = 1.0 - PPR_DAMPING_FACTOR
PPR_EPSILON = 1e-4
# ENC-TSK-S13 (N3): an anchor whose degree exceeds this walks *1..2 (not *1..3) in
# the Cypher fallback, so an ENC-FTR-062-class hub cannot fan out over the graph.
try:
    HUB_DEGREE_THRESHOLD = int(os.environ.get("HUB_DEGREE_THRESHOLD", "150"))
except ValueError:
    HUB_DEGREE_THRESHOLD = 150
FALLBACK_MAX_HOPS = 3
FALLBACK_HUB_HOPS = 2


def _default_graph_signal_mode() -> str:
    env = os.environ.get("GRAPH_SIGNAL_MODE", "").strip().lower()
    if env in _GRAPH_SIGNAL_MODES:
        return env
    fn = os.environ.get("AWS_LAMBDA_FUNCTION_NAME", "").strip().lower()
    return "inproc_ppr" if fn.endswith("-gamma") else "cypher_fallback"


def _resolve_graph_signal_mode(params: Optional[Dict]) -> str:
    """Per-request override (internal/agent-gated upstream) else the env default."""
    override = str((params or {}).get("graph_signal_mode") or "").strip().lower()
    if override in _GRAPH_SIGNAL_MODES:
        return override
    return _default_graph_signal_mode()

# Cache the GDS availability probe so every hybrid call does not re-probe.
_GDS_PROBE_CACHE_TTL_SECONDS = 300
_gds_probe_state: Dict[str, Any] = {"checked_at": 0.0, "available": None}

# ---------------------------------------------------------------------------
# Lazy singletons
# ---------------------------------------------------------------------------

_neo4j_driver = None
_secretsmanager = None

# ENC-TSK-F36 / ENC-ISS-268 / DOC-D4CB8048798B — Bolt driver pool config.
# NAT Gateway silently drops idle TCP flows at 350s; setting
# max_connection_lifetime=300 forces proactive socket recycling below that
# window so the cached pool never hands the caller a half-open socket. The
# ~48s warm-invocation hang observed in ENC-ISS-268 was Bolt connection
# acquisition blocking on such a dead socket before retrying. keep_alive
# enables TCP keepalives, connection_acquisition_timeout caps the wait, and
# max_connection_pool_size avoids unbounded growth under fan-out.
_NEO4J_MAX_CONNECTION_LIFETIME_S = 300
_NEO4J_CONNECTION_ACQUISITION_TIMEOUT_S = 120
_NEO4J_MAX_CONNECTION_POOL_SIZE = 20

# ENC-ISS-311 / ENC-TSK-G98: hard wall-clock budget for the anchored graph signal.
# Per-query Aura Graph Analytics session creation (gds.graph.project {memory:'2GB'})
# can exceed the synchronous read budget; bounding it here degrades the graph signal
# to empty instead of timing out the whole hybrid response (RRF fuses whatever
# signals return). The performant fix (pre-materialized projection) is a follow-up.
_GRAPH_SIGNAL_DEADLINE_S = 8.0

# ENC-ISS-312 / ENC-TSK-G99: canned inputs for the functional health probe.
_HEALTH_PROBE_PROJECT = "enceladus"
_HEALTH_PROBE_TOKEN = "governance"

# ENC-FTR-101 (Option B) — pre-materialized standing projection config.
# DOC-6EFD5DB32CD8 Rev 11/14 + io field guide DOC-D4CB8048798B. When
# GDS_STANDING_PROJECTION_PREFIX is unset the feature is OFF and every warm-path
# call returns immediately, so the request path behaves exactly as before
# (per-query gds.graph.project then Cypher proxy under the deadline). When set,
# an out-of-band refresher (_handle_refresh_projection, EventBridge-scheduled)
# maintains a single standing named projection that the request path queries
# warm. GDS_WEIGHT_PROPERTY selects the relationship weight used by pageRank
# ('weight' today; flips to 'flow_weight' once ENC-FTR-108 writes adaptive
# weights into the slot this projection initializes to 1.0).
_GDS_STANDING_PROJECTION_PREFIX = os.environ.get("GDS_STANDING_PROJECTION_PREFIX", "").strip()
_GDS_HARD_DISABLED = os.environ.get("GDS_HARD_DISABLED", "").strip().lower() in ("1", "true", "yes", "on")  # ENC-ISS-465/J41: hard-disable AGA/GDS -> cypher_fallback (kills Graph Analytics Serverless cost)
_GDS_SESSION_MEMORY = os.environ.get("GDS_SESSION_MEMORY", "2GB").strip() or "2GB"
_GDS_WEIGHT_PROPERTY = os.environ.get("GDS_WEIGHT_PROPERTY", "weight").strip() or "weight"
_GDS_FLOW_WEIGHT_PROPERTY = "flow_weight"
# ENC-TSK-J03: PPR/PageRank reads flow_weight (not static type weight) when set.
_GDS_PPR_WEIGHT_PROPERTY = (
    os.environ.get("GDS_PPR_WEIGHT_PROPERTY", _GDS_FLOW_WEIGHT_PROPERTY).strip()
    or _GDS_FLOW_WEIGHT_PROPERTY
)
_GDS_PROJECTION_META_LABEL = "GdsProjectionMeta"
try:
    _GDS_PROJECTION_MAX_AGE_S = int(os.environ.get("GDS_PROJECTION_MAX_AGE_S", "3600"))
except (TypeError, ValueError):
    _GDS_PROJECTION_MAX_AGE_S = 3600

# ENC-FTR-082 Phase A (AC-1): raw pathway-telemetry sink. When PATHWAY_TELEMETRY_BUCKET
# is set (Wave 2 CFN grants s3:PutObject + injects the env vars) each hybrid call
# appends one JSONL object under s3://{bucket}/{prefix}/wave_id=<wid>/<ts>-<uuid>.jsonl.
# Until then the emitter degrades to a structured CloudWatch log line
# ('PATHWAY_TELEMETRY {json}') via the already-granted logs:PutLogEvents — so the
# Wave-1 code deploy is safe before the IAM/env wave lands. It never raises into the
# request path.
PATHWAY_TELEMETRY_BUCKET = os.environ.get("PATHWAY_TELEMETRY_BUCKET", "").strip()
PATHWAY_TELEMETRY_PREFIX = (
    os.environ.get("PATHWAY_TELEMETRY_PREFIX", "pathway-telemetry").strip()
    or "pathway-telemetry"
)
# Bounded wall-clock budget for the supplementary edge-reconstruction walk (AC-1
# edges_traversed / AC-10 edge_participation). Smaller than the graph-signal budget
# so telemetry can never add the full _GRAPH_SIGNAL_DEADLINE_S to a response again.
try:
    _PATHWAY_EDGE_DEADLINE_S = float(os.environ.get("PATHWAY_EDGE_DEADLINE_S", "2.0"))
except (TypeError, ValueError):
    _PATHWAY_EDGE_DEADLINE_S = 2.0

# ENC-FTR-087 Phase 1 — wave-close drift telemetry sink. When DRIFT_TELEMETRY_TABLE
# is set (01-data.yaml provisions the table; 02-compute.yaml grants PutItem + injects
# the env var) each wave-close event writes one d_centroid_L2 + d_spectral record to
# the per-project DynamoDB time series (queryable via the project-timestamp-index GSI).
DRIFT_TELEMETRY_TABLE = os.environ.get("DRIFT_TELEMETRY_TABLE", "").strip()

# ENC-FTR-109 / ENC-TSK-K05 — stigmergic exploration trace sink (telemetry-only).
STIGMERGIC_TRACE_TABLE = os.environ.get("STIGMERGIC_TRACE_TABLE", "").strip()

_s3 = None
_dynamodb = None
_cloudwatch = None


def _get_secretsmanager():
    global _secretsmanager
    if _secretsmanager is None:
        import boto3
        from botocore.config import Config
        _secretsmanager = boto3.client(
            "secretsmanager",
            region_name=SECRETS_REGION,
            config=Config(retries={"max_attempts": 3, "mode": "standard"}),
        )
    return _secretsmanager


def _get_s3():
    """Lazy S3 client for the AC-1 pathway-telemetry sink. Tight timeouts + a single
    attempt so a slow/unavailable S3 cannot materially extend the hybrid response;
    the caller (_emit_pathway_telemetry) catches and suppresses all errors."""
    global _s3
    if _s3 is None:
        import boto3
        from botocore.config import Config
        _s3 = boto3.client(
            "s3",
            region_name=SECRETS_REGION,
            config=Config(
                connect_timeout=1,
                read_timeout=2,
                retries={"max_attempts": 1, "mode": "standard"},
            ),
        )
    return _s3


_CONTENT_STORE = None


def _content_store(s3: Any = None):
    """DVP-TSK-B20 (isolation W4g): every pathway-telemetry/ object access goes through content_store.

    CONTENT_STORE_MODE=dual writes the content bucket AND PATHWAY_TELEMETRY_BUCKET (legacy); CONTENT_STORE_READ=legacy keeps
    every read (close_wave, flow_weight_refresh) on the legacy bucket until all writers are dual. legacy (default) is
    byte-identical to a raw s3 call. Bound to the given client (default _get_s3()); rebuilt if the client or the legacy
    bucket changes. Callers must only use it when PATHWAY_TELEMETRY_BUCKET is set.
    """
    global _CONTENT_STORE
    client = s3 if s3 is not None else _get_s3()
    if _CONTENT_STORE is None or _CONTENT_STORE.s3 is not client or _CONTENT_STORE.legacy_bucket != PATHWAY_TELEMETRY_BUCKET:
        try:
            from content_store import ContentStore  # shipped to the function root by .build_extras
        except ImportError:  # local tests: the canonical shared-layer copy
            from enceladus_shared.content_store import ContentStore
        env = dict(os.environ)
        env["LEGACY_BUCKET"] = PATHWAY_TELEMETRY_BUCKET
        _CONTENT_STORE = ContentStore.from_env(client, env)
    return _CONTENT_STORE


def _get_dynamodb():
    """Lazy low-level DynamoDB client for the ENC-FTR-087 wave-close drift sink."""
    global _dynamodb
    if _dynamodb is None:
        import boto3
        from botocore.config import Config
        _dynamodb = boto3.client(
            "dynamodb",
            region_name=SECRETS_REGION,
            config=Config(retries={"max_attempts": 3, "mode": "standard"}),
        )
    return _dynamodb


def _get_cloudwatch():
    """Lazy CloudWatch client for the ENC-TSK-K43 GraphHealth lambda2 metric
    publisher (mirrors _get_dynamodb / _get_s3 lazy-singleton convention)."""
    global _cloudwatch
    if _cloudwatch is None:
        import boto3
        from botocore.config import Config
        _cloudwatch = boto3.client(
            "cloudwatch",
            region_name=SECRETS_REGION,
            config=Config(retries={"max_attempts": 3, "mode": "standard"}),
        )
    return _cloudwatch


_SPURIOUS_ATTRACTOR_RECENT_LIMIT = 5


def _recent_spurious_attractor_rate(project_id: str) -> Optional[float]:
    """ENC-TSK-I91 (ENC-FTR-105 AC-7) — best-effort mean of the most recent
    non-null spurious_attractor_rate values for a project.

    Read-only Query against the project-timestamp-index GSI on the existing
    enceladus-drift-telemetry table — the same IAM grant ENC-TSK-I85 already
    provisioned for the wave-close write path (DriftTelemetryTableAccess /
    dynamodb:Query), so this adds no new infrastructure. Surfaced on the
    adjacency search_type (ENC-FTR-085 / ENC-TSK-I88) so the nightly
    percolation-monitor Lambda — which reads the graph exclusively through this
    endpoint — can fold a recent spurious_attractor_rate aggregate into its own
    telemetry without gaining a new DynamoDB grant of its own.

    Returns None (rather than raising) on any failure, missing table config, or
    when no recent record carries a non-null rate, so this enrichment can never
    break the adjacency page it rides along on.
    """
    if not DRIFT_TELEMETRY_TABLE:
        return None
    try:
        resp = _get_dynamodb().query(
            TableName=DRIFT_TELEMETRY_TABLE,
            IndexName="project-timestamp-index",
            KeyConditionExpression="project_id = :pid",
            ExpressionAttributeValues={":pid": {"S": project_id}},
            ScanIndexForward=False,
            Limit=_SPURIOUS_ATTRACTOR_RECENT_LIMIT,
        )
    except Exception:  # noqa: BLE001 — enrichment must never break adjacency reads
        logger.warning(
            "[WARNING] recent spurious_attractor_rate lookup failed project_id=%s",
            project_id, exc_info=True,
        )
        return None

    values: List[float] = []
    for item in resp.get("Items", []):
        n = item.get("spurious_attractor_rate", {}).get("N")
        if n is None:
            continue
        try:
            values.append(float(n))
        except (TypeError, ValueError):
            continue
    if not values:
        return None
    return sum(values) / len(values)


def _get_neo4j_credentials() -> Dict[str, str]:
    sm = _get_secretsmanager()
    resp = sm.get_secret_value(SecretId=NEO4J_SECRET_NAME)
    return json.loads(resp["SecretString"])


def _function_engine_stage() -> bool:
    """True only for the stage falkordb with FALKORDB_FUNCTION_NAME set (ENC-TSK-T87-0F). The stages neo4j and dual-write
    (and any unset value) are False, so nothing below changes for them."""
    return _graph_repo.function_engine_stage()


def _get_neo4j_driver():
    global _neo4j_driver
    if _neo4j_driver is None:
        if _function_engine_stage():
            # ENC-TSK-T87-0F: stage falkordb with the in-network function named by the settings: the reader runs on
            # FalkorDB through the function; no neo4j package, no Neo4j secret, no connection pool.
            try:
                _neo4j_driver = _graph_repo.open_repository({}).driver
                return _neo4j_driver
            except Exception:
                logger.exception("[ERROR] Failed to initialize the function engine")
                return None
        try:
            _graph_repo.require_driver()
        except ImportError:
            logger.error("[ERROR] neo4j driver not installed")
            return None
        try:
            creds = _get_neo4j_credentials()
            uri = creds["NEO4J_URI"]
            user = creds.get("NEO4J_USERNAME", "neo4j")
            password = creds["NEO4J_PASSWORD"]
            _neo4j_driver = _graph_repo.open_repository(
                {"NEO4J_URI": uri, "NEO4J_USERNAME": user, "NEO4J_PASSWORD": password},
                driver_options=dict(
                    max_connection_lifetime=_NEO4J_MAX_CONNECTION_LIFETIME_S,
                    connection_acquisition_timeout=_NEO4J_CONNECTION_ACQUISITION_TIMEOUT_S,
                    max_connection_pool_size=_NEO4J_MAX_CONNECTION_POOL_SIZE,
                    keep_alive=True,
                ),
            ).driver
        except Exception:
            logger.exception("[ERROR] Failed to initialize Neo4j driver")
            return None
    return _neo4j_driver


def _rebuild_neo4j_driver():
    """Close the cached Bolt driver and rebuild it.

    Invoked when verify_connectivity() fails, indicating the cached pool is
    holding dead TCP sockets (typical after a Lambda container freeze that
    exceeded the NAT 350s idle-kill window). Does not touch server-side
    state; the AuraDB session and AGA compute instance are unaffected.
    """
    global _neo4j_driver
    if _neo4j_driver is not None:
        try:
            _neo4j_driver.close()
        except Exception:
            logger.warning("[WARNING] Bolt driver close raised during rebuild", exc_info=True)
    _neo4j_driver = None
    _invalidate_driver_liveness()
    return _get_neo4j_driver()


# ENC-TSK-S19 (PLN-103 N15): skip the verify_connectivity Bolt round-trip when this
# driver was proven live within DRIVER_LIVENESS_TTL_S (default 60). Wall-clock
# (time.time) is used on purpose: it advances across a Lambda freeze, so a thawed
# container whose pool may be NAT-killed (350 s) re-verifies instead of trusting a
# stale stamp. Any rebuild/failure resets the stamp.
try:
    DRIVER_LIVENESS_TTL_S = float(os.environ.get("DRIVER_LIVENESS_TTL_S", "60"))
except ValueError:
    DRIVER_LIVENESS_TTL_S = 60.0
_driver_verified: Tuple[int, float] = (0, 0.0)  # (id(driver), time.time() at verify)


def _mark_driver_verified(driver) -> None:
    global _driver_verified
    _driver_verified = (id(driver), time.time())


def _invalidate_driver_liveness() -> None:
    """Forget the liveness stamp (call after any query failure on the pool)."""
    global _driver_verified
    _driver_verified = (0, 0.0)


def _ensure_live_driver(driver):
    """Probe the Bolt pool and rebuild on failure.

    Returns a driver with at least one proven-live connection, or None if
    rebuild also failed. Cheap on the happy path (one round-trip, skipped when
    the driver was verified within DRIVER_LIVENESS_TTL_S); only rebuilds when
    the pool has decayed.
    """
    if driver is None:
        return _get_neo4j_driver()
    vid, vat = _driver_verified
    if DRIVER_LIVENESS_TTL_S > 0 and vid == id(driver) and 0 <= time.time() - vat < DRIVER_LIVENESS_TTL_S:
        return driver
    try:
        driver.verify_connectivity()
        _mark_driver_verified(driver)
        return driver
    except Exception as exc:
        logger.warning(
            "[WARNING] Bolt pool verify_connectivity failed (%s) — rebuilding driver",
            exc,
        )
        return _rebuild_neo4j_driver()


# ---------------------------------------------------------------------------
# Response helpers
# ---------------------------------------------------------------------------

def _cors_headers() -> Dict[str, str]:
    return {
        "Access-Control-Allow-Origin": CORS_ORIGIN,
        "Access-Control-Allow-Credentials": "true",
        "Access-Control-Allow-Methods": "GET, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Authorization, Cookie, X-Coordination-Internal-Key",
    }


def _response(status_code: int, body: Any) -> Dict[str, Any]:
    return {
        "statusCode": status_code,
        "headers": {**_cors_headers(), "Content-Type": "application/json"},
        "body": json.dumps(body, default=str),
    }


def _error(status_code: int, message: str, **extra) -> Dict[str, Any]:
    code = str(extra.pop("code", "") or "").strip().upper()
    if not code:
        if status_code == 400:
            code = "INVALID_INPUT"
        elif status_code in {401, 403}:
            code = "PERMISSION_DENIED"
        elif status_code >= 500:
            code = "INTERNAL_ERROR"
    retryable = bool(extra.pop("retryable", status_code >= 500))
    body = {
        "success": False,
        "error": message,
        "error_envelope": {
            "code": code,
            "message": message,
            "retryable": retryable,
            "details": dict(extra),
        },
    }
    return _response(status_code, body)


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

def _has_enceladus_id_token(event: Dict) -> bool:
    """True when the request carries an enceladus_id_token cookie (header or APIGW v2 array)."""
    headers = event.get("headers") or {}
    cookie_header = headers.get("cookie") or headers.get("Cookie") or ""
    cookie_parts = [
        part.strip()
        for part in cookie_header.split(";")
        if isinstance(part, str) and part.strip()
    ]
    event_cookies = event.get("cookies") or []
    if isinstance(event_cookies, list):
        cookie_parts.extend(
            part.strip()
            for part in event_cookies
            if isinstance(part, str) and part.strip()
        )
    elif isinstance(event_cookies, str) and event_cookies.strip():
        cookie_parts.append(event_cookies.strip())
    return any(part.startswith("enceladus_id_token=") for part in cookie_parts)


def _cookie_token(event: Dict) -> str:
    """The enceladus_id_token cookie value (header or APIGW v2 array), or ''."""
    headers = event.get("headers") or {}
    parts = [p.strip() for p in (headers.get("cookie") or headers.get("Cookie") or "").split(";") if p.strip()]
    event_cookies = event.get("cookies") or []
    if isinstance(event_cookies, list):
        parts.extend(p.strip() for p in event_cookies if isinstance(p, str) and p.strip())
    elif isinstance(event_cookies, str) and event_cookies.strip():
        parts.append(event_cookies.strip())
    for part in parts:
        if part.startswith("enceladus_id_token="):
            return part[len("enceladus_id_token="):].strip()
    return ""


def _verify_cognito_token(token: str) -> Dict[str, Any]:
    """Claims of a sign-in token that _decode_pool_token accepts and whose issuer is this user pool, or ValueError."""
    claims = _decode_pool_token(token)
    from enceladus_shared import auth as _shared_auth  # importable: _decode_pool_token has just used it

    pool = _shared_auth.COGNITO_USER_POOL_ID
    if claims.get("iss") != "https://cognito-idp.%s.amazonaws.com/%s" % (pool.split("_", 1)[0], pool):
        raise ValueError("token issuer is not this user pool")
    return claims


def _decode_pool_token(token: str) -> Dict[str, Any]:
    """Verify a sign-in token against the user pool's published keys and return its claims, or raise ValueError.

    Two token kinds are accepted, both signed by this pool's keys and unexpired: the ID token the web app sends in the
    enceladus_id_token cookie (audience = this app client, the check the feed function and the shared layer make), and an
    access token issued to this same app client (token_use access, client_id = this app client). Anything else is refused,
    and so is every request when the pool settings are missing or the key set cannot be fetched (the answer is 401)."""
    if not token:
        raise ValueError("no token")
    try:
        from enceladus_shared import auth as _shared_auth
    except Exception as exc:  # noqa: BLE001
        raise ValueError("token check unavailable") from exc
    if not (_shared_auth.COGNITO_USER_POOL_ID and _shared_auth.COGNITO_CLIENT_ID):
        raise ValueError("token check not configured")
    try:
        claims = _shared_auth._verify_token(token)
        if "exp" not in claims:
            raise ValueError("token has no expiry")
        return claims
    except ValueError as id_token_error:
        # an access token carries no audience: same keys, same signature and expiry checks, then the client must be ours
        try:
            import jwt as _jwt  # PyJWT from this function's requirements; _verify_token above already refused if it is missing

            header = _jwt.get_unverified_header(token)
            if header.get("alg") != "RS256":
                raise ValueError("unexpected token algorithm")
            key = _shared_auth._get_jwks().get(header.get("kid"))
            if key is None:
                raise ValueError("unknown key id")
            claims = _jwt.decode(token, key, algorithms=["RS256"], options={"verify_exp": True, "verify_aud": False, "require": ["exp"]})
        except Exception:  # noqa: BLE001 - network, key or signature failure: refuse, with the first reason
            raise id_token_error
        if claims.get("token_use") == "access" and claims.get("client_id") == _shared_auth.COGNITO_CLIENT_ID:
            return claims
        raise id_token_error
    except Exception as exc:  # noqa: BLE001 - e.g. the key set could not be fetched (network error)
        raise ValueError("token check failed: %s" % type(exc).__name__) from exc


def _verified_claims(event: Dict) -> Optional[Dict[str, Any]]:
    """Verified claims of the request's cookie or bearer token, or None. Never raises."""
    candidates = []
    cookie = _cookie_token(event)
    if cookie:
        candidates.append(cookie)
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    auth_header = headers.get("authorization", "")
    if auth_header.startswith("Bearer "):
        candidates.append(auth_header[len("Bearer "):].strip())
    for token in candidates:
        try:
            return _verify_cognito_token(token)
        except ValueError as exc:
            logger.warning("[WARNING] sign-in token refused: %s", str(exc)[:120])
        except Exception:  # noqa: BLE001
            logger.warning("[WARNING] sign-in token refused: check failed", exc_info=True)
    return None


def _authenticate(event: Dict) -> Optional[str]:
    """Validate auth. Returns error message or None if authenticated."""
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}

    # Check internal API key
    internal_key = headers.get("x-coordination-internal-key", "")
    if internal_key and COORDINATION_INTERNAL_API_KEY:
        valid_keys = {COORDINATION_INTERNAL_API_KEY}
        if COORDINATION_INTERNAL_API_KEY_PREVIOUS:
            valid_keys.add(COORDINATION_INTERNAL_API_KEY_PREVIOUS)
        if internal_key.strip() in valid_keys:
            return None

    # Cognito token: the enceladus_id_token cookie (APIGW HTTP API v2 may pass it via event.cookies[]) or a bearer token,
    # verified against the user pool's keys (ENC-TSK-U99).
    if _verified_claims(event) is not None:
        return None

    return "Authentication required"


# ---------------------------------------------------------------------------
# Graph queries
# ---------------------------------------------------------------------------

def _node_to_dict(node, include_embedding: bool = False) -> Dict[str, Any]:
    """Convert a Neo4j Node to a serializable dict.

    ENC-TSK-R81-0F (ENC-FTR-089 contract): the raw `embedding` vector (256 floats,
    ~5 KB JSON) is research-only egress served ONLY by search_type=embeddings_for.
    Every other node serialisation strips it server-side. The hybrid path is the
    sole internal caller that opts in (include_embedding=True) because corroboration
    reads the vectors in-process; it strips them again before responding.
    """
    props = dict(node)
    if not include_embedding:
        props.pop("embedding", None)
    props["_labels"] = sorted(node.labels)
    return props


# ENC-TSK-R81-0F: per-node byte budget for neighbors payloads (AC-2: < 1 KB).
NEIGHBOR_NODE_MAX_BYTES = 1000
_NEIGHBOR_STRING_FLOOR = 48


def _compact_neighbor_node(node: Dict[str, Any], max_bytes: int = NEIGHBOR_NODE_MAX_BYTES) -> Dict[str, Any]:
    """Bound one neighbors node to `max_bytes` of JSON without dropping identity.

    Drops the embedding and any other numeric-vector property, then truncates the
    longest string properties (with an ellipsis) until the node fits. record_id,
    project_id, status and the other short fields are never touched in practice.
    """
    out = {
        k: v for k, v in node.items()
        if k != "embedding"
        and not (isinstance(v, list) and len(v) > 16 and all(isinstance(x, (int, float)) for x in v))
    }

    def _size() -> int:
        return len(json.dumps(out, default=str).encode("utf-8"))

    guard = 0
    while _size() > max_bytes and guard < 64:
        guard += 1
        longest_key = max(
            (k for k, v in out.items() if isinstance(v, str) and len(v) > _NEIGHBOR_STRING_FLOOR),
            key=lambda k: len(out[k]),
            default=None,
        )
        if longest_key is None:
            break
        cur = out[longest_key]
        excess = _size() - max_bytes
        keep = max(_NEIGHBOR_STRING_FLOOR, len(cur) - excess - 8)
        if keep >= len(cur):
            keep = len(cur) - 1
        out[longest_key] = cur[:keep].rstrip() + "\u2026"
    return out


_ALLOWED_EDGE_TYPES = frozenset({
    "CHILD_OF", "RELATED_TO", "BELONGS_TO", "ADDRESSES", "IMPLEMENTS",
    "BLOCKS", "BLOCKED_BY", "DUPLICATES", "DUPLICATED_BY", "RELATES_TO",
    "PARENT_OF", "CHILD_OF_TYPED", "DEPENDS_ON", "DEPENDED_ON_BY",
    "CLONES", "CLONED_BY", "AFFECTS", "AFFECTED_BY", "TESTS", "TESTED_BY",
    "CONSUMES_FROM", "PRODUCES_FOR",
    # ENC-ISS-150: Plan edge types (projected by graph_sync)
    "PLAN_CONTAINS", "PLAN_ATTACHED_DOC", "PLAN_IMPLEMENTS",
    # ENC-TSK-983: Lesson edge types
    "LEARNED_FROM", "TEACHES", "SUPERSEDES", "SUPERSEDED_BY",
    # ENC-FTR-061: Handoff edge types
    "HANDS_OFF", "HANDED_OFF_BY",
    # ENC-TSK-960: Coordination dispatch edge types
    "DISPATCHES", "DISPATCHED_BY",
    # ENC-FTR-076 / ENC-TSK-E08: Component proposal provenance
    "COMPONENT_PROPOSED_BY",
    "PROPOSES_COMPONENT",
    # ENC-PLN-014 / ENC-FTR-065: Document edge types
    "DOC_ATTACHED_TO_PLAN",  # inverse of PLAN_ATTACHED_DOC
    "INFORMED_BY",            # GDMP provenance (Document -> Document)
    "INFORMS",                # inverse GDMP provenance
    # ENC-FTR-077: Docstore subtype edges
    "INVESTIGATES",           # Document (coe) -> Issue/Task
    "INVESTIGATED_BY",        # Issue/Task -> Document (coe)
    "TRACKS_WAVE_OF",         # Document (wave) -> Plan
    "HAS_WAVE_DOC",           # Plan -> Document (wave)
    # GMF: Generational Metabolism Framework (DOC-63420302EF65 §8.2)
    "SUCCEEDS",               # Generation -> Generation (lineage)
    "BELONGS_TO_GENERATION",  # Feature -> Generation
    "SYNTHESIZED_IN",         # Lesson -> Chapter document
    "SEEDS_THESIS_OF",        # Chapter document -> Generation
    "ADVANCES_GENERATION",    # DeploymentDecision -> Generation
    "TARGETS_GENERATION",     # Task/Lesson -> Generation
    "EXECUTES_WITHIN",        # Plan -> Generation
    # ENC-FTR-076 v2 / ENC-TSK-F45: Component-task lifecycle edges (OGTM registration)
    "DESIGNS",                # Component -> Task
    "DESIGNED_BY",            # Task -> Component
    # IMPLEMENTS already registered above (generic Task->Feature); also used for Component->Task
    "IMPLEMENTED_BY",         # Task -> Component
    "DEPLOYS",                # Component -> Task
    "DEPLOYED_BY",            # Task -> Component
    # ENC-FTR-098 / ENC-TSK-G35: MENTIONS edge auto-extracted from prose by
    # graph_sync._reconcile_mentions_edges(). Properties: source ('auto_mention'
    # | 'backfill' | 'audit_recompute'), extracted_from_field. See dictionary
    # entity graph_sync.mentions_extraction for the full extraction contract.
    "MENTIONS",
    # ENC-FTR-082 Phase A / AC-6 (OGTM): Pathway-telemetry traversal edge.
    # Registered for traversability (tracker.graphsearch edge_types=['PATHWAY_TRAVERSED'])
    # but deliberately NOT added to GRAPH_EDGE_WEIGHTS — a telemetry edge must not
    # perturb hybrid retrieval scoring in Phase A (the weighted overlay is AC-2).
    # Materialized via the ENC-FTR-049 relationship-record path and projected by
    # graph_sync RELATIONSHIP_TYPE_TO_EDGE_LABEL; labels must stay byte-identical
    # across both lambdas (ENC-ISS-178).
    "PATHWAY_TRAVERSED",
    # ENC-TSK-C08 / ENC-FTR-064 (OGTM): Handoff Consolidation Engine provenance
    # edges. CONSOLIDATED_FROM: Lesson-candidate Document -> source Handoff
    # Documents. PROPOSED_BY: candidate -> proposer (the HCE feature/agent).
    # Field-projected by graph_sync from the candidate's consolidated_from /
    # proposed_by fields; labels must stay byte-identical across both lambdas.
    "CONSOLIDATED_FROM", "CONSOLIDATES",
    "PROPOSED_BY", "PROPOSES",
    "TRAVERSED_BY",
    # ENC-TSK-J04 / ENC-FTR-074 Ph3: agent identity/session/credential lifecycle edges.
    # Projected by graph_sync from the agent-store streams (_reconcile_agent_edges /
    # _project_mutated_edge). Registered here so tracker.graphsearch edge_types=[...]
    # queries traverse them; labels are byte-identical to graph_sync
    # RELATIONSHIP_TYPE_TO_EDGE_LABEL values (ENC-ISS-178 drift guard).
    "AUTHENTICATED_AS",   # AgentSession -> AgentIdentity
    "OWNED_BY",           # AgentCredential -> AgentIdentity
    "DERIVED_FROM",       # AgentCredential -> parent AgentCredential (rotation lineage)
    "TRIGGERED_BY",       # AgentSession -> triggering session/routine
    "MUTATED",            # AgentSession -> any record it wrote (write_source.provider)
    # DVP-TSK-968 / DVP-FTR-106 (RP-0 s8): Recipe / RecipeRun edges (byte-identical to graph_sync).
    "RECIPE_USES_TOOL",
    "TOOL_USED_BY_RECIPE",
    "RECIPE_SERVES_PROJECT",
    "PROJECT_SERVED_BY_RECIPE",
    "RECIPE_IMPLEMENTS_FEATURE",
    "IMPLEMENTED_BY_RECIPE",
    "RUN_INSTANCE_OF_RECIPE",
    "RECIPE_HAS_RUN",
    "RUN_OPENED_ESCALATION",
    "ESCALATION_OPENED_BY_RUN",
})


NODE_ANSWER_MAX_BYTES = 4_500_000   # ENC-TSK-T87-0P: below the 6 MB a Lambda answer may carry
NODE_READ_MAX_SECONDS = 8.0         # the connector and ELR stop waiting at 20 s (API Gateway at 30 s): the nodes are read until this much time has passed;
                                    # a chunk of 200 nodes takes up to about 2.7 s (the function's slowest calls), so the reading ends within about 11 s
_NODE_FETCH_CHUNK = 200            # nodes per function reply: 200 x (embedding 5.6 KB + text 3 KB) stays under 2 MB


# ENC-TSK-T87-2A: BOTH release orders are safe. A new function with an old caller (no field): the reply is what it always was. A new caller with an old
# function (the field is unknown and ignored): the reply still carries the embedding and the answer is the same, only the wire is as big as before.
# Here graph_query_api goes first (its merge releases it); the graph function follows by Graph Plane Deploy.
_NODE_READ_OMIT = ("embedding",)


class _LazyNodes:
    """Nodes of a function-backed engine by engine id, read a chunk at a time and only when the answer being built asks for the next
    one: when the answer is full (size) or the time is up, no further chunk is requested. ``ids`` is the order in which the answer
    is built. The first chunk is always read; after that the time is checked before every chunk (``timed_out``)."""

    def __init__(self, engine, ids: List[Any], max_seconds: Optional[float] = None) -> None:
        import time as _time
        self._engine = engine
        self._ids = list(dict.fromkeys(ids))
        self._pos = 0
        self._cache: Dict[Any, Any] = {}
        self._clock = _time.monotonic
        self._deadline = self._clock() + (NODE_READ_MAX_SECONDS if max_seconds is None else max_seconds)
        self.timed_out = False
        self.chunks = 0

    def get(self, ident: Any) -> Any:
        while ident not in self._cache and self._pos < len(self._ids) and not self.timed_out:
            if self.chunks and self._clock() >= self._deadline:
                self.timed_out = True
                break
            chunk = self._ids[self._pos:self._pos + _NODE_FETCH_CHUNK]
            self._pos += len(chunk)
            self.chunks += 1
            # ENC-TSK-T87-2A: these nodes go through _node_to_dict, which drops the embedding: the function leaves it out of the reply
            # (a FunctionEngine only; any other engine, and a function that does not know the field, still answer as before)
            _omit = self._engine.omitting(*_NODE_READ_OMIT) if isinstance(self._engine, _graph_repo.FunctionEngine) else contextlib.nullcontext()
            with _omit:
                _rows = self._engine.query(_FORMS().NODES_BY_ENGINE_IDS_CYPHER, {"ids": chunk}, read_only=True)
            for r in _rows:
                self._cache[r["nid"]] = r["n"]
            for i in chunk:                                     # an id of a chunk that was read is read, also when its node is gone
                self._cache.setdefault(i, None)
        return self._cache.get(ident)


def _FORMS():
    import falkordb_forms as _fforms
    return _fforms


def _nodes_within_budget(order: List[Any], lazy: "_LazyNodes") -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """_node_to_dict of each node, in ``order``, until their JSON reaches NODE_ANSWER_MAX_BYTES ("size") or the time of the reads is up
    ("time"); the rest is neither read nor returned."""
    nodes: List[Dict[str, Any]] = []
    used = 0
    for ident in order:
        raw = lazy.get(ident)
        if raw is None:
            if lazy.timed_out:
                return nodes, "time"
            continue                                            # the node was deleted since the walk
        nd = _node_to_dict(raw)
        used += len(json.dumps(nd, default=str))
        if used > NODE_ANSWER_MAX_BYTES:
            return nodes, "size"
        nodes.append(nd)
    return nodes, None


def _mark_limit_cut(out: Dict[str, Any], cap: int, what: str = "") -> None:
    """ENC-TSK-T87-1Z: a fixed cap cut the answer and more really exists (the caller read one row past the cap): say so, with the cap.
    Fields only added; nothing the answer already carried changes."""
    out["truncated"] = True
    out["truncated_by"] = "limit"
    out["limit"] = cap
    out["summary"] = str(out.get("summary", "")) + f" (truncated: {what}more exists past the limit of {cap})"


def _query_traversal(driver, project_id: str, params: Dict) -> Dict:
    """Walk edge hierarchy from a record_id. Supports configurable edge_type (default CHILD_OF)."""
    record_id = params.get("record_id", "")
    if not record_id:
        return {"error": "record_id required for traversal search"}
    depth = min(int(params.get("depth", 2)), MAX_DEPTH)
    direction = params.get("direction", "down")
    edge_type = params.get("edge_type", "CHILD_OF").upper()
    min_weight = params.get("min_weight", "")

    if edge_type not in _ALLOWED_EDGE_TYPES:
        return {"error": f"Invalid edge_type: {edge_type}. Allowed: {sorted(_ALLOWED_EDGE_TYPES)}"}

    weight_filter = ""
    if min_weight:
        weight_filter = f" AND ALL(rel IN relationships(path) WHERE COALESCE(rel.weight, 1.0) >= {float(min_weight)})"

    if direction == "up":
        cypher = (
            f"MATCH path = (start)-[:{edge_type}*1..{depth}]->(ancestor) "
            f"WHERE start.record_id = $record_id AND start.project_id = $project_id{weight_filter} "
            "UNWIND nodes(path) AS n "
            "RETURN DISTINCT n"
        )
    elif direction == "both":
        cypher = (
            f"MATCH path = (start)-[:{edge_type}*1..{depth}]-(related) "
            f"WHERE start.record_id = $record_id AND start.project_id = $project_id{weight_filter} "
            "UNWIND nodes(path) AS n "
            "RETURN DISTINCT n"
        )
    else:  # down
        cypher = (
            f"MATCH path = (child)-[:{edge_type}*1..{depth}]->(start) "
            f"WHERE start.record_id = $record_id AND start.project_id = $project_id{weight_filter} "
            "UNWIND nodes(path) AS n "
            "RETURN DISTINCT n"
        )

    # ENC-TSK-T87-0O/0P: on the function-backed engine the walk has an explicit limit one row below the engine's (a result at the limit
    # raises there, and the engine would cut it silently), and the reply says when the limit was reached. Each node of a function reply
    # carries its 256-float embedding (3 to 5 KB) that _node_to_dict drops afterwards, so the nodes are not returned by the walk: it
    # returns their engine ids, and the nodes are read in chunks, only as far as the answer is built (_LazyNodes). Neo4j: statement and reply unchanged.
    _trav_limit: Optional[int] = None
    _trav_fe = _graph_repo.function_engine_of(_graph_repo.as_repository(driver))
    truncated_by: Optional[str] = None
    if _trav_fe is not None:
        _trav_cap = _trav_fe.result_cap()
        if _trav_cap:
            _trav_limit = _trav_cap - 1
        cypher = _FORMS().traversal_ids_cypher(cypher, limited=bool(_trav_limit))
        _trav_params: Dict[str, Any] = {"record_id": record_id, "project_id": project_id}
        if _trav_limit is not None:
            _trav_params["limit"] = _trav_limit
        with _trav_fe.heavy(depth >= HEAVY_DEPTH):
            ids = [r["nid"] for r in _trav_fe.query(cypher, _trav_params, read_only=True)]
        nodes, truncated_by = _nodes_within_budget(ids, _LazyNodes(_trav_fe, ids))
        if _trav_limit is not None and len(ids) >= _trav_limit:
            truncated_by = truncated_by or "limit"
    else:
        with _graph_repo.as_repository(driver).session() as session:
            result = session.run(cypher, record_id=record_id, project_id=project_id)
            nodes = [_node_to_dict(rec["n"]) for rec in result]

    out = {
        "nodes": nodes,
        "edges": [],
        "paths": [],
        "summary": f"Traversal ({direction}, {edge_type}) from {record_id}, depth {depth}: {len(nodes)} nodes",
        "query_cypher": cypher,
    }
    if truncated_by == "limit":
        out["truncated"] = True
        out["truncated_by"] = "limit"        # ENC-TSK-T87-1Z: the handler passes it on now
        out["limit"] = _trav_limit
        out["summary"] += f" (truncated at {_trav_limit})"
    elif truncated_by in ("size", "time"):
        out["truncated"] = True
        out["truncated_by"] = truncated_by
        out["summary"] += (f" (truncated: the answer reached {NODE_ANSWER_MAX_BYTES} bytes; narrow depth or edge type)" if truncated_by == "size"
                           else f" (truncated: reading the nodes took {NODE_READ_MAX_SECONDS} s; narrow depth or edge type)")
    return out


def _query_neighbors(driver, project_id: str, params: Dict) -> Dict:
    """Find all nodes within N hops via any (or filtered) edge types."""
    record_id = params.get("record_id", "")
    if not record_id:
        return {"error": "record_id required for neighbors search"}
    depth = min(int(params.get("depth", 1)), MAX_DEPTH)
    edge_types_param = params.get("edge_types", "")
    min_weight = params.get("min_weight", "")

    # Build edge pattern: either wildcard or type-filtered
    if edge_types_param:
        if isinstance(edge_types_param, list):
            types = [t.strip().upper() for t in edge_types_param if t.strip()]
        else:
            types = [t.strip().upper() for t in str(edge_types_param).split(",") if t.strip()]
        invalid = [t for t in types if t not in _ALLOWED_EDGE_TYPES]
        if invalid:
            return {"error": f"Invalid edge_types: {invalid}. Allowed: {sorted(_ALLOWED_EDGE_TYPES)}"}
        type_union = "|".join(types)
        edge_pattern = f"[r:{type_union}*1..{depth}]"
    else:
        edge_pattern = f"[r*1..{depth}]"

    # ENC-ISS-886: direction was accepted by every caller but ignored, so
    # direction=outgoing also returned inbound edges. Directed matching also
    # keeps a busy record's inbound neighbors from using up MAX_RESULTS.
    # Omitted, "both" or any other value keeps the undirected behaviour.
    direction = str(params.get("direction") or "both").strip().lower()
    left, right = {"outgoing": ("-", "->"), "incoming": ("<-", "-")}.get(direction, ("-", "-"))

    weight_filter = ""
    if min_weight:
        weight_filter = f"AND ALL(rel IN r WHERE COALESCE(rel.weight, 1.0) >= {float(min_weight)}) "

    # ENC-TSK-L87: neighbor.project_id was previously required to equal the
    # caller's project_id, but MENTIONS (and other) edges are legitimately
    # cross-project -- graph_sync's own write path (_reconcile_mentions_edges)
    # MERGEs edges by record_id only, with no project_id restriction, so a
    # devops task mentioning an enceladus feature in prose gets a real
    # cross-project edge in Neo4j. This read-side filter silently hid every
    # such edge from every "neighbors" consumer (not just the audit), making
    # correctly-written edges permanently unverifiable. Only the START node
    # is scoped to project_id (that's the caller's actual query intent);
    # neighbors may belong to any project.
    # ENC-TSK-P61 (ENC-ISS-715): return EVERY relationship on each path, not
    # just the last hop, and include the START node so the caller never has
    # to fabricate an unlabeled stub for the record the graph is centred on.
    #
    # Verification fix (same task): LIMIT must bound NEIGHBORS, not path
    # rows. The DISTINCT-row form emitted one row per (neighbor, path
    # variant); on a dense 2-hop neighborhood the path variants of a few
    # near neighbors exhausted the LIMIT before other neighbors emitted any
    # row at all — which silently dropped the viewed plan's own first-hop
    # PLAN_CONTAINS edges even though they exist in Neo4j. Paths are now
    # collected per neighbor (capped at 8 variants each) and LIMIT applies
    # to the per-neighbor rows.
    #
    # ENC-TSK-P66 (ENC-ISS-730): the cap must fill NEAREST-FIRST. Without an
    # ORDER BY, Neo4j hands back an arbitrary MAX_RESULTS-sized subset of a
    # dense 2-hop neighborhood, so distance-1 neighbors — the viewed record's
    # own membership ring, the subject of the query — can lose cap slots to
    # distance-2 context (live: 10 of ENC-PLN-082's 15 PLAN_CONTAINS edges).
    # min(size(r)) is the shortest path length per neighbor; ordering on it
    # guarantees every distance-1 neighbor precedes any distance-2 one.
    cypher = (
        f"MATCH (start){left}{edge_pattern}{right}(neighbor) "
        f"WHERE start.record_id = $record_id AND start.project_id = $project_id "
        f"{weight_filter}"
        "WITH start, neighbor, collect("
        "[rel IN r | {type: type(rel), start: startNode(rel).record_id, end: endNode(rel).record_id}]"
        ")[..8] AS path_lists, min(size(r)) AS dist "
        "ORDER BY dist ASC "
        "RETURN neighbor, start, path_lists "
        "LIMIT $limit"
    )

    # ENC-TSK-T85-0L: FalkorDB rejects the statement above (a path value inside collect, run 51556532668). Any engine other
    # than neo4j takes the named-path form; with the engine at neo4j the statement above is sent byte for byte.
    if getattr(_graph_repo.as_repository(driver), "engine_name", "neo4j") != "neo4j":
        import falkordb_forms as _fforms

        cypher = _fforms.neighbors_cypher(left, right, "|".join(types) if edge_types_param else None, depth,
                                          float(min_weight) if min_weight else None)

    nodes = []
    edges = []
    seen_ids: set = set()
    seen_edges: set = set()
    _nb_fe = _graph_repo.function_engine_of(_graph_repo.as_repository(driver))
    if _nb_fe is not None and not edge_types_param and depth > UNFILTERED_MAX_DEPTH:
        return {"error": f"depth above {UNFILTERED_MAX_DEPTH} needs an edge_types filter for neighbors search"}
    with (_nb_fe.omitting(*_NODE_READ_OMIT) if _nb_fe is not None else contextlib.nullcontext()), \
            (_nb_fe.heavy(depth >= HEAVY_DEPTH) if _nb_fe is not None else contextlib.nullcontext()), \
            _graph_repo.as_repository(driver).session() as session:
        # ENC-TSK-T87-1Z: one row past the cap is read (the statement text is unchanged, only the parameter) so a cut is known, not guessed
        _rows = list(session.run(cypher, record_id=record_id, project_id=project_id, limit=MAX_RESULTS + 1))
        _neighbors_cut = len(_rows) > MAX_RESULTS
        for rec in _rows[:MAX_RESULTS]:
            start_node = rec.get("start")
            if start_node is not None:
                snd = _compact_neighbor_node(_node_to_dict(start_node))
                srid = snd.get("record_id", "")
                if srid and srid not in seen_ids:
                    nodes.append(snd)
                    seen_ids.add(srid)
            nd = _compact_neighbor_node(_node_to_dict(rec["neighbor"]))
            rid = nd.get("record_id", "")
            if rid and rid not in seen_ids:
                nodes.append(nd)
                seen_ids.add(rid)
            for path_edges in rec.get("path_lists") or []:
                for edge in path_edges or []:
                    e = dict(edge)
                    s, t, tp = str(e.get("start", "")), str(e.get("end", "")), str(e.get("type", ""))
                    canon = (min(s, t), max(s, t), tp)
                    if canon not in seen_edges:
                        edges.append(e)
                        seen_edges.add(canon)

    out = {
        "nodes": nodes,
        "edges": edges,
        "paths": [],
        "summary": f"Neighbors of {record_id}, depth {depth}: {len(nodes)} nodes, {len(edges)} edges",
        "query_cypher": cypher,
    }
    if _neighbors_cut:
        _mark_limit_cut(out, MAX_RESULTS, "neighbors: ")
    return out


_PATH_ALLOWLIST_CACHE: Dict[str, List[str]] = {}


def _path_edge_allowlist(repo) -> List[str]:
    """Relationship types a Project-avoiding path may use (engines without an in-search path
    predicate). Cached per container. Raises when the live graph has a Project edge type this
    code does not know, so a new Project-touching type fails loudly instead of leaking Project
    hubs into paths (ENC-TSK-T83 contract amendment A2)."""
    cached = _PATH_ALLOWLIST_CACHE.get(getattr(repo, "engine_name", "?"))
    if cached is not None:
        return cached
    known = list(_graph_repo.PROJECT_EDGE_TYPES)
    unexpected = [r.get("t") for r in repo.query(
        "MATCH (:Project)-[r]-() WHERE NOT type(r) IN $known RETURN DISTINCT type(r) AS t LIMIT 5",
        known=known)]
    if unexpected:
        raise RuntimeError(f"relationship types touching Project not in PROJECT_EDGE_TYPES: {unexpected}")
    types = [r["relationshipType"] for r in repo.query(
        "CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType")]
    allowed = sorted(t for t in types if t not in known)
    if not allowed:
        raise RuntimeError("no relationship types available for path search")
    _PATH_ALLOWLIST_CACHE[getattr(repo, "engine_name", "?")] = allowed
    return allowed


def _query_path(driver, project_id: str, params: Dict) -> Dict:
    """Find shortest path between two record_ids."""
    from_id = params.get("from_record_id", "")
    to_id = params.get("to_record_id", "")
    if not from_id or not to_id:
        return {"error": "from_record_id and to_record_id required for path search"}
    max_depth = min(int(params.get("depth", 5)), MAX_DEPTH)

    _repo = _graph_repo.as_repository(driver)
    if getattr(_repo, "engine_name", "neo4j") == "neo4j":
        # Aura keeps the in-search path predicate: the shortest path that avoids Project hubs.
        cypher = (
            f"MATCH (a), (b), path = shortestPath((a)-[*..{max_depth}]-(b)) "
            "WHERE a.record_id = $from_id AND a.project_id = $project_id "
            "AND b.record_id = $to_id AND b.project_id = $project_id "
            "AND NONE(n IN nodes(path) WHERE 'Project' IN labels(n)) "
            "RETURN path"
        )
    else:
        # ENC-TSK-T83-0D / contract amendment A2: shortestPath bound in a WITH clause over every
        # relationship type except those that touch a Project node (exact, ~50 ms on FalkorDB;
        # shortest-then-filter is wrong on a third of pairs, a bounded variable-length match times out).
        try:
            allowed = _path_edge_allowlist(_repo)
        except _graph_repo.GraphEngineBusy:
            raise      # ENC-TSK-T87-1S: a full queue is not "path search unavailable"
        except RuntimeError as exc:
            logger.error("[ERROR] path search allowlist: %s", exc)
            return {"error": f"path search unavailable: {exc}"}
        cypher = (
            "MATCH (a), (b) "
            "WHERE a.record_id = $from_id AND a.project_id = $project_id "
            "AND b.record_id = $to_id AND b.project_id = $project_id "
            f"WITH a, b, shortestPath((a)-[:{'|'.join(allowed)}*..{max_depth}]-(b)) AS path "
            "WHERE path IS NOT NULL "
            "RETURN path"
        )

    paths = []
    nodes = []
    with _graph_repo.as_repository(driver).session() as session:
        result = session.run(cypher, from_id=from_id, to_id=to_id, project_id=project_id)
        for rec in result:
            path = rec["path"]
            path_nodes = [_node_to_dict(n) for n in path.nodes]
            path_rels = [
                {"type": r.type, "start": r.start_node["record_id"], "end": r.end_node["record_id"]}
                for r in path.relationships
            ]
            paths.append({"nodes": path_nodes, "relationships": path_rels})
            nodes.extend(path_nodes)

    if not paths:
        return {
            "nodes": [],
            "edges": [],
            "paths": [],
            "summary": f"No path found between {from_id} and {to_id} within depth {max_depth}",
            "query_cypher": cypher,
        }

    return {
        "nodes": nodes,
        "edges": [],
        "paths": paths,
        "summary": f"Path from {from_id} to {to_id}: {len(paths)} path(s) found",
        "query_cypher": cypher,
    }


def _query_keyword(driver, project_id: str, params: Dict) -> Dict:
    """Title-matched nodes plus immediate neighbors."""
    search_query = params.get("query", "")
    if not search_query:
        return {"error": "query required for keyword search"}
    record_type = params.get("record_type", "")

    if record_type:
        label_map = {"task": "Task", "issue": "Issue", "feature": "Feature", "recipe": "Recipe", "recipe_run": "RecipeRun"}
        label = label_map.get(record_type.lower(), "")
        if label:
            cypher = (
                f"MATCH (n:{label}) "
                "WHERE n.project_id = $project_id "
                "AND (toLower(n.title) CONTAINS toLower($search_query) OR n.record_id CONTAINS toUpper($search_query)) "
                "OPTIONAL MATCH (n)-[r]-(neighbor) "
                "WHERE neighbor.project_id = $project_id "
                "RETURN DISTINCT n, collect(DISTINCT neighbor) AS neighbors "
                "LIMIT $limit"
            )
        else:
            return {"error": f"Invalid record_type: {record_type}"}
    else:
        cypher = (
            "MATCH (n) "
            "WHERE n.project_id = $project_id "
            "AND (toLower(n.title) CONTAINS toLower($search_query) OR n.record_id CONTAINS toUpper($search_query)) "
            "OPTIONAL MATCH (n)-[r]-(neighbor) "
            "WHERE neighbor.project_id = $project_id "
            "RETURN DISTINCT n, collect(DISTINCT neighbor) AS neighbors "
            "LIMIT $limit"
        )

    nodes = []
    seen = set()
    truncated_by: Optional[str] = None
    _kw_cut = False
    _kw_fe = _graph_repo.function_engine_of(_graph_repo.as_repository(driver))
    if _kw_fe is not None:
        # ENC-TSK-T87-0P: the matches and ALL their neighbours (a hub has hundreds) would each carry a 256-float embedding in the function's
        # reply: the statement returns engine ids and the nodes are read in chunks; the answer stops at its size budget and says so.
        cypher = _FORMS().keyword_ids_cypher(cypher)
        rows = _kw_fe.query(cypher, {"project_id": project_id, "search_query": search_query, "limit": MAX_RESULTS + 1}, read_only=True)
        if len(rows) > MAX_RESULTS:      # ENC-TSK-T87-1Z: one match past the cap was read
            _kw_cut = True
            rows = rows[:MAX_RESULTS]
        order: List[Tuple[Any, bool]] = []
        for row in rows:
            order.append((row["nid"], True))
            order.extend((i, False) for i in (row.get("nbrs") or []) if i is not None)
        lazy = _LazyNodes(_kw_fe, [i for i, _ in order])           # read in the order the answer is built, a chunk at a time
        used = 0
        for ident, is_match in order:
            raw = lazy.get(ident)
            if raw is None:
                if lazy.timed_out:
                    truncated_by = "time"
                    break
                continue                                            # deleted since the statement
            nd = _node_to_dict(raw)
            nrid = nd.get("record_id", "")
            if nrid in seen or (not is_match and not nrid):         # as the Neo4j loop: a match is kept once, a neighbour needs an id
                continue
            used += len(json.dumps(nd, default=str))
            if used > NODE_ANSWER_MAX_BYTES:
                truncated_by = "size"
                break
            if is_match:
                nd["_match"] = True
            nodes.append(nd)
            seen.add(nrid)
    else:
        with _graph_repo.as_repository(driver).session() as session:
            result = list(session.run(cypher, project_id=project_id, search_query=search_query, limit=MAX_RESULTS + 1))
            if len(result) > MAX_RESULTS:    # ENC-TSK-T87-1Z: one match past the cap was read
                _kw_cut = True
                result = result[:MAX_RESULTS]
            for rec in result:
                main_node = _node_to_dict(rec["n"])
                rid = main_node.get("record_id", "")
                if rid not in seen:
                    main_node["_match"] = True
                    nodes.append(main_node)
                    seen.add(rid)
                for neighbor in rec.get("neighbors", []):
                    if neighbor is not None:
                        nd = _node_to_dict(neighbor)
                        nrid = nd.get("record_id", "")
                        if nrid and nrid not in seen:
                            nodes.append(nd)
                            seen.add(nrid)

    matched = sum(1 for n in nodes if n.get("_match"))
    out = {
        "nodes": nodes,
        "edges": [],
        "paths": [],
        "summary": f"Keyword '{search_query}': {matched} matches, {len(nodes)} total nodes (with neighbors)",
        "query_cypher": cypher,
    }
    if truncated_by:
        out["truncated"] = True
        out["truncated_by"] = truncated_by
        out["summary"] += (f" (truncated: the answer reached {NODE_ANSWER_MAX_BYTES} bytes; narrow the query or record_type)" if truncated_by == "size"
                           else f" (truncated: reading the nodes took {NODE_READ_MAX_SECONDS} s; narrow the query or record_type)")
    elif _kw_cut:
        _mark_limit_cut(out, MAX_RESULTS, "matches: ")
    return out


# ---------------------------------------------------------------------------
# ENC-TSK-I81 / ENC-FTR-088: graph Laplacian read action
# ---------------------------------------------------------------------------
# Resolves a vertex set (keyword query or explicit record_ids), materializes the
# induced subgraph adjacency over EXISTING typed edges (no new edge types — OGTM
# N/A, AC-4), and computes the smallest-k Laplacian eigenpairs via
# scipy.sparse.linalg.eigsh (AC-2). Returns a CSR adjacency (base64 float32 data
# + base64 int32 indices/indptr), the Fiedler vector, the k smallest eigenvalues,
# the degree vector, and an index->record_id vertex_map. From adjacency_csr +
# degrees a client reconstructs L = D - A (combinatorial) or the symmetric
# normalized Laplacian L_sym = I - D^{-1/2} A D^{-1/2} — the spectral object the
# Wave-Close Drift Telemetry d_spectral measurement consumes (ENC-FTR-087, AC-3).
#
# The DEFAULT normalization is combinatorial (L = D - A): its smallest eigenvalue
# is identically 0 for ANY graph (the constant vector is always in the null
# space), so eigenvalues[0] < 0.001 holds even for an edge-sparse / disconnected
# 10-node subgraph (AC-5). normalization='normalized' is offered as an opt-in for
# scale-invariant spectral comparison.


def _b64_array(arr, np_dtype: str) -> str:
    """Base64-encode a numpy array's raw little-endian bytes for compact, lossless
    transport of CSR components (AC-1 adjacency_csr 'base64 float32' contract)."""
    import base64
    import numpy as np
    return base64.b64encode(
        np.ascontiguousarray(arr, dtype=np_dtype).tobytes()
    ).decode("ascii")


LAPLACIAN_BFS_MAX_HOPS = 64
LAPLACIAN_BFS_MAX_VISITED = 50000
LAPLACIAN_HOP_PAGE = 2000   # ENC-TSK-T87-0O: distinct neighbour ids per statement on the function engine


def _laplacian_giant_component_sample(driver, project_id: str, limit: int) -> Optional[Dict]:
    """ENC-TSK-R80-0J (U4): sample the project's giant component for lambda2.

    The previous default took the alphabetically-first ``limit`` record_ids, so a
    single zero-degree stub (or any vertex whose neighbors fell outside the
    slice) made the induced subgraph disconnected and lambda2 identically 0.
    This seeds a BFS at the highest-degree non-placeholder vertex, walks the whole
    connected component level by level, and keeps the first ``limit`` vertices in
    BFS order. Every kept vertex (after the seed) was reached through an earlier
    kept vertex, so the induced subgraph is connected by construction.

    Returns {ids, component_size, component_coverage, query_cypher} or None when
    no seed resolves (caller falls back to the degree-filtered legacy query).
    component_coverage = len(ids) / component_size (1.0 when the whole giant
    component fits under ``limit``).
    """
    seed_cypher = (
        "MATCH (n)-[]-(m) "
        "WHERE n.project_id = $project_id AND m.project_id = $project_id "
        "AND coalesce(n.is_placeholder, false) = false "
        "AND coalesce(m.is_placeholder, false) = false "
        "AND n.record_id IS NOT NULL "  # ENC-TSK-T85-0D: a node without one (Project) cannot seed the walk
        "RETURN n.record_id AS seed, count(m) AS d ORDER BY d DESC, seed LIMIT 1"
    )
    hop_cypher = (
        "MATCH (a)-[]-(b) "
        "WHERE a.project_id = $project_id AND b.project_id = $project_id "
        "AND a.record_id IN $frontier "
        "AND coalesce(b.is_placeholder, false) = false "
        "RETURN DISTINCT b.record_id AS nbr"
    )
    # ENC-TSK-T87-0O: on the function-backed engine one hop is read a page of distinct neighbour ids at a time (keyset on the id: the
    # DISTINCT values are unique), so a hop never reaches the engine's row limit. Neo4j: the statement above, unchanged.
    _hop_fe = _graph_repo.function_engine_of(_graph_repo.as_repository(driver))
    _hop_page = 0
    if _hop_fe is not None:
        import falkordb_forms as _fforms
        seed_cypher = _fforms.LAPLACIAN_SEED_CYPHER   # ENC-TSK-T87-1G: the relationship named and counted; Neo4j keeps the text above
        _hop_cap = _hop_fe.result_cap()
        _hop_page = min(LAPLACIAN_HOP_PAGE, _hop_cap - 1) if _hop_cap else LAPLACIAN_HOP_PAGE
        hop_page_cypher = (
            "MATCH (a)-[]-(b) "
            "WHERE a.project_id = $project_id AND b.project_id = $project_id "
            "AND a.record_id IN $frontier "
            "AND coalesce(b.is_placeholder, false) = false AND b.record_id > $after "
            "RETURN DISTINCT b.record_id AS nbr ORDER BY nbr LIMIT $page"
        )
    with _graph_repo.as_repository(driver).session() as session:
        seed = None
        for rec in session.run(seed_cypher, project_id=project_id):
            seed = rec.get("seed")
            break
        if not seed:
            return None
        order: List[str] = [seed]
        seen = {seed}
        frontier = [seed]
        for _ in range(LAPLACIAN_BFS_MAX_HOPS):
            if not frontier or len(seen) >= LAPLACIAN_BFS_MAX_VISITED:
                break
            found = set()
            if _hop_fe is not None:
                hop_rows: Any = (r for batch in _graph_repo.paged_rows(
                    _hop_fe, hop_page_cypher, {"project_id": project_id, "frontier": frontier, "page": _hop_page},
                    cursor_param="after", cursor_column="nbr", page_size=_hop_page, start="") for r in batch)
            else:
                hop_rows = session.run(hop_cypher, project_id=project_id, frontier=frontier)
            for rec in hop_rows:
                nbr = rec.get("nbr")
                if nbr and nbr not in seen:
                    found.add(nbr)
            frontier = sorted(found)  # deterministic; parents always precede children
            seen.update(frontier)
            order.extend(frontier)
    component_size = len(order)
    ids = order[:limit]
    return {
        "ids": ids,
        "component_size": component_size,
        "component_coverage": round(len(ids) / component_size, 6) if component_size else 0.0,
        "query_cypher": f"{seed_cypher} ;; {hop_cypher}",
        # ENC-TSK-T87-1Z: the component is walked whole (its size is at hand), so a cut at the limit is known, not guessed
        "limit_cut": component_size > len(ids),
        "limit": limit,
    }


def _laplacian_select_vertices(driver, project_id: str, params: Dict) -> Dict:
    """Resolve the ordered vertex set for the induced subgraph.

    Selection precedence: explicit record_ids (comma list) -> keyword
    vertex_set_query (title/record_id CONTAINS) -> all project nodes. Placeholder
    nodes (ENC-TSK-E06 is_placeholder) are excluded so edge-target stubs never
    enter the spectrum. Returns {ids, query_cypher} or {error}.
    """
    try:
        limit = int(params.get("limit", LAPLACIAN_MAX_VERTICES) or LAPLACIAN_MAX_VERTICES)
    except (TypeError, ValueError):
        return {"error": "limit must be an integer"}
    limit = max(2, min(limit, LAPLACIAN_MAX_VERTICES))

    record_ids_param = params.get("record_ids", "")
    vertex_set_query = (params.get("vertex_set_query", "") or "").strip()

    explicit_ids: List[str] = []
    if record_ids_param:
        if isinstance(record_ids_param, list):
            explicit_ids = [str(x).strip() for x in record_ids_param if str(x).strip()]
        else:
            explicit_ids = [x.strip() for x in str(record_ids_param).split(",") if x.strip()]

    if explicit_ids:
        cypher = (
            "MATCH (n) "
            "WHERE n.project_id = $project_id AND n.record_id IN $ids "
            "AND coalesce(n.is_placeholder, false) = false "
            "RETURN DISTINCT n.record_id AS rid ORDER BY rid LIMIT $limit"
        )
        run_params = {"project_id": project_id, "ids": explicit_ids, "limit": limit + 1}
    elif vertex_set_query:
        cypher = (
            "MATCH (n) "
            "WHERE n.project_id = $project_id "
            "AND coalesce(n.is_placeholder, false) = false "
            "AND (toLower(coalesce(n.title, '')) CONTAINS toLower($q) "
            "OR n.record_id CONTAINS toUpper($q)) "
            "RETURN DISTINCT n.record_id AS rid ORDER BY rid LIMIT $limit"
        )
        run_params = {"project_id": project_id, "q": vertex_set_query, "limit": limit + 1}
    else:
        # ENC-TSK-R80-0J: default selection samples the giant component (BFS),
        # not the alphabetically-first ids. If no seed resolves, fall back to the
        # first ids restricted to non-isolated (degree >= 1) vertices.
        sampled = _laplacian_giant_component_sample(driver, project_id, limit)
        if sampled is not None:
            sampled["sampling"] = "giant_component_bfs"
            return sampled
        cypher = (
            "MATCH (n) "
            "WHERE n.project_id = $project_id "
            "AND coalesce(n.is_placeholder, false) = false "
            "AND (n)-[]-() "
            "RETURN DISTINCT n.record_id AS rid ORDER BY rid LIMIT $limit"
        )
        run_params = {"project_id": project_id, "limit": limit + 1}

    with _graph_repo.as_repository(driver).session() as session:
        result = session.run(cypher, **run_params)
        ids = [rec["rid"] for rec in result if rec.get("rid")]
    # ENC-TSK-T87-1Z: one id past the limit was read (statement text unchanged, only the parameter)
    limit_cut = len(ids) > limit
    return {"ids": ids[:limit], "query_cypher": cypher, "sampling": "explicit_or_filtered", "limit_cut": limit_cut, "limit": limit}


def _query_laplacian(driver, project_id: str, params: Dict) -> Dict:
    """Compute the induced-subgraph Laplacian spectrum (ENC-FTR-088).

    Params: vertex_set_query | record_ids (selection), edge_type_filter
    (restrict adjacency to existing edge types), k (smallest eigenpairs,
    default 3), limit, normalization ('combinatorial' default | 'normalized').
    """
    # --- parameters ---
    try:
        k = int(params.get("k", LAPLACIAN_DEFAULT_K) or LAPLACIAN_DEFAULT_K)
    except (TypeError, ValueError):
        return {"error": "k must be an integer"}
    if k < 1:
        return {"error": "k must be >= 1"}

    normalization = (params.get("normalization", "combinatorial") or "combinatorial").strip().lower()
    if normalization not in {"combinatorial", "normalized"}:
        return {"error": "normalization must be 'combinatorial' or 'normalized'"}

    edge_type_filter = params.get("edge_type_filter", "")
    etypes: List[str] = []
    if edge_type_filter:
        if isinstance(edge_type_filter, list):
            etypes = [t.strip().upper() for t in edge_type_filter if str(t).strip()]
        else:
            etypes = [t.strip().upper() for t in str(edge_type_filter).split(",") if t.strip()]
        invalid = [t for t in etypes if t not in _ALLOWED_EDGE_TYPES]
        if invalid:
            return {"error": f"Invalid edge_type_filter: {invalid}. Allowed: {sorted(_ALLOWED_EDGE_TYPES)}"}

    # --- vertex set ---
    selection = _laplacian_select_vertices(driver, project_id, params)
    if "error" in selection:
        return selection
    ids: List[str] = selection["ids"]
    n = len(ids)
    if n < 2:
        return {
            "error": (
                f"Laplacian requires at least 2 vertices; vertex set resolved {n}. "
                "Broaden vertex_set_query, pass more record_ids, or raise limit."
            )
        }
    idx = {rid: i for i, rid in enumerate(ids)}

    # --- induced-subgraph edges over EXISTING edge types (no new edge types) ---
    if etypes:
        edge_cypher = (
            "MATCH (a)-[r]-(b) "
            "WHERE a.project_id = $project_id AND b.project_id = $project_id "
            "AND a.record_id IN $ids AND b.record_id IN $ids AND type(r) IN $etypes "
            "RETURN DISTINCT a.record_id AS s, b.record_id AS t"
        )
        edge_run = {"project_id": project_id, "ids": ids, "etypes": etypes}
    else:
        edge_cypher = (
            "MATCH (a)-[r]-(b) "
            "WHERE a.project_id = $project_id AND b.project_id = $project_id "
            "AND a.record_id IN $ids AND b.record_id IN $ids "
            "RETURN DISTINCT a.record_id AS s, b.record_id AS t"
        )
        edge_run = {"project_id": project_id, "ids": ids}

    pairs: set = set()  # unordered {(i, j) : i < j} — binary, undirected adjacency
    with _graph_repo.as_repository(driver).session() as session:
        result = session.run(edge_cypher, **edge_run)
        for rec in result:
            s, t = rec.get("s"), rec.get("t")
            if s is None or t is None or s == t:
                continue
            i, j = idx.get(s), idx.get(t)
            if i is None or j is None:
                continue
            pairs.add((min(i, j), max(i, j)))

    # --- sparse Laplacian + smallest-k eigenpairs via scipy.sparse.linalg.eigsh ---
    import numpy as np
    from scipy.sparse import csr_matrix, diags
    from scipy.sparse.linalg import eigsh

    rows: List[int] = []
    cols: List[int] = []
    data: List[float] = []
    for (i, j) in pairs:
        rows.extend((i, j))
        cols.extend((j, i))
        data.extend((1.0, 1.0))
    adjacency = csr_matrix((data, (rows, cols)), shape=(n, n), dtype="float64")
    adjacency.sum_duplicates()
    adjacency.sort_indices()

    degrees = np.asarray(adjacency.sum(axis=1)).ravel()

    if normalization == "normalized":
        with np.errstate(divide="ignore", invalid="ignore"):
            d_inv_sqrt = 1.0 / np.sqrt(degrees)
        d_inv_sqrt[~np.isfinite(d_inv_sqrt)] = 0.0  # isolated vertices -> 0
        d_mat = diags(d_inv_sqrt)
        laplacian = (diags(np.ones(n)) - (d_mat @ adjacency @ d_mat)).tocsr()
        formula = "L_sym = I - D^(-1/2) A D^(-1/2)"
    else:
        laplacian = (diags(degrees) - adjacency).tocsr()
        formula = "L = D - A"

    k_req = min(k, n)
    want = min(max(k_req, 2), n)  # at least 2 so the Fiedler vector (index 1) exists

    # eigsh (ARPACK) requires 0 < want < n and is unstable for tiny / near-full
    # spectra; it also rejects an all-zero operator ("Starting vector is zero"),
    # which is exactly the edgeless-subgraph case (L = 0). Fall back to dense eigh
    # for those, and on any convergence failure. The mandated
    # scipy.sparse.linalg.eigsh drives the normal path (e.g. the AC-5 10-node
    # subgraph). A deterministic start vector keeps repeated calls reproducible.
    if n <= 3 or want >= n or laplacian.nnz == 0:
        evals, evecs = np.linalg.eigh(laplacian.toarray())
        eig_method = "dense_eigh"
    else:
        try:
            v0 = np.random.default_rng(0).standard_normal(n)
            evals, evecs = eigsh(laplacian, k=want, which="SA", v0=v0)
            eig_method = "eigsh_SA"
        except Exception:
            logger.warning("[WARNING] eigsh failed; dense eigh fallback", exc_info=True)
            evals, evecs = np.linalg.eigh(laplacian.toarray())
            eig_method = "dense_eigh_fallback"

    order = np.argsort(evals)
    evals = evals[order]
    evecs = evecs[:, order]

    eigenvalues = [float(x) for x in evals[:k_req]]
    fiedler = np.asarray(evecs[:, 1]).ravel()
    fiedler_vector = [float(x) for x in fiedler]

    adjacency_csr = {
        "encoding": "base64",
        "byte_order": "little",
        "dtype": {"data": "float32", "indices": "int32", "indptr": "int32"},
        "shape": [n, n],
        "nnz": int(adjacency.nnz),
        "data_b64": _b64_array(adjacency.data, "<f4"),
        "indices_b64": _b64_array(adjacency.indices, "<i4"),
        "indptr_b64": _b64_array(adjacency.indptr, "<i4"),
    }

    lambda0 = eigenvalues[0] if eigenvalues else float("nan")
    _lap_out = {
        "nodes": [],
        "edges": [],
        "paths": [],
        "vertex_map": ids,
        "adjacency_csr": adjacency_csr,
        "degrees": [float(x) for x in degrees],
        "eigenvalues": eigenvalues,
        "fiedler_vector": fiedler_vector,
        "laplacian": {
            "n": n,
            "k": k_req,
            "edge_count": len(pairs),
            "sampling": selection.get("sampling"),
            "component_size": selection.get("component_size"),
            "component_coverage": selection.get("component_coverage"),
            "normalization": normalization,
            "formula": formula,
            "weighted": False,
            "eig_method": eig_method,
            "edge_type_filter": etypes or None,
            "reconstruct": (
                "A = scipy.sparse.csr_matrix((b64decode(data_b64,float32), "
                "b64decode(indices_b64,int32), b64decode(indptr_b64,int32)), shape); "
                "D = diag(A.sum(axis=1)); combinatorial L = D - A; "
                "normalized L_sym = D^(-1/2) (D - A) D^(-1/2)."
            ),
        },
        "summary": (
            f"Laplacian ({normalization}) over {n} vertices, {len(pairs)} edges; "
            f"{len(eigenvalues)} smallest eigenvalues (lambda0={lambda0:.6g}), "
            f"Fiedler dim {len(fiedler_vector)} via {eig_method}"
        ),
        "query_cypher": f"{selection['query_cypher']} ;; {edge_cypher}",
    }
    if selection.get("limit_cut"):
        _mark_limit_cut(_lap_out, int(selection.get("limit") or LAPLACIAN_MAX_VERTICES), "vertices: ")
    return _lap_out


# ---------------------------------------------------------------------------
# ENC-TSK-B92 Phase 1: Three-signal hybrid retrieval
# ---------------------------------------------------------------------------
# Implements vector (HNSW cosine) + graph (PPR or Cypher fallback) + keyword
# (full-text title/description) ranking, combined via Reciprocal Rank Fusion
# (k=60). Backward-compatible: when target records lack embeddings the vector
# rank is empty and RRF degrades to graph + keyword only. When GDS is not
# available, graph signal degrades to native-Cypher edge-walk scoring using
# per-relationship-type weights per LSN-029.
#
# FSRS-6 Lesson post-filter (B62 scope #3/#4): Lessons below the T3 retrieval-
# invisible threshold (stability < 0.7) are suppressed from the fused result
# unless include_below_threshold=true is passed.


def _gds_repo(driver):
    """The repository for a graph-data-science call, or None when the engine refuses GDS
    (FalkorDB). Callers degrade exactly as they do when the plugin is absent (ENC-TSK-T83-0E)."""
    repo = _graph_repo.as_repository(driver)
    try:
        repo.require_gds()
    except _graph_repo.refusals("UnsupportedOnEngine"):   # ENC-TSK-T87-1P: the layer's own class of this refusal too
        return None
    return repo


def _gds_skipped_on_engine(driver) -> Optional[str]:
    """ENC-TSK-T85-0K: why the GDS arms of the graph signal are not tried, when the reason is the ENGINE: the GDS procedures do not exist
    on FalkorDB, so nothing is sent (see _gds_repo) and the answer must SAY so rather than look like an empty or failed signal.
    None for Neo4j, where the answer stays byte for byte what it was."""
    return None if _gds_repo(driver) is not None else "skipped: gds_unsupported_on_engine"


def _check_gds_available(driver) -> bool:
    """Probe gamma AuraDB for the GDS plugin. Cached for 5 minutes.

    Returns True if CALL gds.list() succeeds; False otherwise. Never raises.
    """
    if _GDS_HARD_DISABLED:
        return False  # ENC-ISS-465/J41: force cypher_fallback; never create an AGA session
    _repo = _gds_repo(driver)
    if _repo is None:
        return False
    import time as _time
    now = _time.time()
    if (
        _gds_probe_state["available"] is not None
        and (now - _gds_probe_state["checked_at"]) < _GDS_PROBE_CACHE_TTL_SECONDS
    ):
        return bool(_gds_probe_state["available"])

    available = False
    try:
        with _repo.session() as session:
            session.run("CALL gds.list() YIELD name RETURN name LIMIT 1").consume()
        available = True
    except Exception as exc:
        logger.info("[INFO] GDS plugin not available on AuraDB: %s", exc)
        available = False

    _gds_probe_state["checked_at"] = now
    _gds_probe_state["available"] = available
    return available


def _compute_query_embedding(query_text: str) -> Optional[List[float]]:
    """Invoke Titan V2 via the canonical graph_sync/embedding.py contract.

    Import is deferred so the module can be packaged into the Lambda zip by
    deploy.sh alongside the lambda_function.py entry point.
    """
    try:
        import embedding as _embedding
    except Exception:
        logger.warning("[WARNING] embedding module unavailable — vector signal will be empty")
        return None
    try:
        return _embedding.invoke_titan_v2(query_text)
    except Exception:
        logger.exception("[ERROR] query embedding failed")
        return None


# ENC-TSK-S10 (PLN-103 W1.3 / N14): record-mode anchor-embedding reuse. When the
# hybrid call carries anchor_record_id and the query text is the record-derived
# one (MCP context.py: normalized "<title> <intent>"[:300]), the anchor node's
# stored 256-d embedding is used to query the HNSW indexes instead of a Titan
# round trip. `vector_source` is an internal/agent-only per-request override.
_VECTOR_SOURCES = ("auto", "anchor", "titan")


def _normalize_embedding(value: Any) -> Optional[List[float]]:
    """Return value as a non-empty list of floats, else None (never raises)."""
    if not isinstance(value, (list, tuple)) or not value:
        return None
    try:
        return [float(x) for x in value]
    except (TypeError, ValueError):
        return None


def _read_anchor_embedding(driver, project_id: str, anchor_record_id: str):
    """One Cypher read: (stored embedding | None, record-derived query text)."""
    try:
        rec = _graph_repo.as_repository(driver).query_one(
            "MATCH (a) WHERE a.record_id = $rid AND a.project_id = $project_id "
            "RETURN a.embedding AS embedding, a.title AS title, a.intent AS intent LIMIT 1",
            rid=anchor_record_id,
            project_id=project_id,
        )
        if rec is None:
            return None, ""
        title, intent = rec.get("title"), rec.get("intent")
        derived = ""
        if isinstance(title, str):
            derived = " ".join(f"{title} {intent if isinstance(intent, str) else ''}".split())[:300].strip()
        return _normalize_embedding(rec.get("embedding")), derived
    except _graph_repo.GraphEngineBusy:
        raise      # ENC-TSK-T87-1S: a full engine queue is not "no embedding": no silent change of the query vector
    except Exception:
        logger.warning("[WARNING] anchor embedding read failed for %s", anchor_record_id, exc_info=True)
        return None, ""


def _resolve_query_embedding(driver, project_id: str, query_text: str,
                             anchor_record_id: str, params: Dict) -> Tuple[Optional[List[float]], str]:
    """Pick the vector-signal query embedding. Returns (embedding, vector_source).

    vector_source: 'anchor' (stored anchor embedding, no Bedrock call), 'titan'
    (Titan V2 query embedding) or 'titan_fallback' (anchor path was eligible but the
    node had no usable embedding).
    """
    mode = str(params.get("vector_source") or "auto").strip().lower()
    if mode not in _VECTOR_SOURCES:
        mode = "auto"
    fallback = False
    if anchor_record_id and mode != "titan":
        stored, derived = _read_anchor_embedding(driver, project_id, anchor_record_id)
        if mode == "anchor" or (derived and query_text == derived):
            if stored is not None:
                return stored, "anchor"
            fallback = True
    return _compute_query_embedding(query_text), ("titan_fallback" if fallback else "titan")


# ENC-TSK-V41-0B: a signal that FAILED is named in the reply; it is never the same thing as a signal that found nothing.
_MISSING_VECTOR_INDEX_TEXTS = ("no vector index", "no such vector schema index", "unable to find an index")


class HybridSignalsFailed(RuntimeError):
    """One or more hybrid signals failed and there is no result to show: 503, never a 200 with an empty list."""

    def __init__(self, failed):
        self.failed = sorted(failed)
        super().__init__("hybrid search signals failed: " + ", ".join(self.failed))


def _degraded_marker(failed) -> Dict[str, Any]:
    """The reply fields of a partial hybrid answer; none when every signal that ran succeeded."""
    names = sorted(set(failed))
    if not names:
        return {}
    logger.warning("[WARNING] hybrid search degraded: failed signals=%s", ",".join(names))
    return {"degraded": True, "degraded_signals": names}


_VECTOR_LABEL_MAX_WORKERS = 6  # ENC-TSK-S20: bounded pool for per-label HNSW queries


def _hybrid_vector_ranks(
    driver,
    project_id: str,
    query_embedding: List[float],
    k_per_label: int,
    record_type_filter: Optional[str] = None,
    failures: Optional[set] = None,
) -> List[Dict[str, Any]]:
    """Query each per-label HNSW index and return a merged ranked list.

    Returns a list of {record_id, score, label, rank} dicts sorted by score
    desc. Each label contributes up to k_per_label candidates; duplicates
    (same record_id across labels) are kept by highest score.
    """
    # Scope to a single label when record_type is set.
    if record_type_filter:
        label = record_type_filter.capitalize()
        labels_to_query = [label] if label in LABEL_VECTOR_INDEXES else []
    else:
        labels_to_query = list(LABEL_VECTOR_INDEXES.keys())

    # ENC-TSK-S20 (PLN-103 N16 / P103-R17): the per-label HNSW queries are independent,
    # so run them concurrently (bounded pool, ONE session per label query - sessions are
    # not thread-safe, the driver is). Results are merged in the original label order, so
    # dedup (highest score wins, first label wins ties) and ranking match the sequential
    # implementation exactly. A failing label degrades only that label.
    def _query_label(label: str) -> List[Any]:
        index_name = LABEL_VECTOR_INDEXES[label]
        rows: List[Any] = []
        try:
            # ENC-TSK-I07 (Dedup P3): superseded twins are excluded from the vector recall signal.
            for rec in _graph_repo.as_repository(driver).vector_search(
                label, "embedding", query_embedding, k_per_label,
                project_id=project_id, exclude_superseded=True,
            ):
                rid = rec.get("rid")
                if rid:
                    rows.append((rid, float(rec.get("score") or 0.0)))
        except Exception as exc:
            if _graph_repo.is_engine_busy(exc):
                raise      # ENC-TSK-T87-1S: not a missing label, also when the layer words it as "no vector index"
            # Index missing or unreachable - log and continue with other labels.
            logger.warning("[WARNING] vector index %s query failed: %s", index_name, exc)
            text = str(exc).lower()
            if failures is not None and not any(t in text for t in _MISSING_VECTOR_INDEX_TEXTS):
                failures.add("vector")
            return []
        return rows

    if len(labels_to_query) > 1:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(len(labels_to_query), _VECTOR_LABEL_MAX_WORKERS)
        ) as _pool:
            per_label_rows = list(_pool.map(_query_label, labels_to_query))
    else:
        per_label_rows = [_query_label(lb) for lb in labels_to_query]

    by_rid: Dict[str, Dict[str, Any]] = {}
    for label, rows in zip(labels_to_query, per_label_rows):
        for rid, score in rows:
            prev = by_rid.get(rid)
            if prev is None or score > prev["score"]:
                by_rid[rid] = {"record_id": rid, "score": score, "label": label}

    ranked = sorted(by_rid.values(), key=lambda d: d["score"], reverse=True)
    for idx, item in enumerate(ranked, start=1):
        item["rank"] = idx
    return ranked


def _hybrid_graph_ranks_gds(
    driver,
    project_id: str,
    anchor_record_id: str,
    top_n: int,
) -> List[Dict[str, Any]]:
    """Personalized PageRank via GDS per LSN-029 contract.

    Uses gds.pageRank.stream with the anchor record as the personalization
    source, damping=0.85, maxIterations=25, per-relationship-type weight
    projection. Never persists state (no gds.pageRank.write).
    """
    # Build a named graph projection on the fly. Projection name includes a
    # per-invocation random suffix so concurrent calls for the same anchor do
    # not collide on gds.graph.drop / gds.graph.project. Without the suffix,
    # two Lambdas fan-out on the same anchor would race and one would fail
    # with FlightRuntimeException: INVALID_ARGUMENT: There's already a job
    # running with jobId ... (DOC-D4CB8048798B §Concurrency Hazards). GDS
    # auto-cleans anonymous projections; we still drop on completion for
    # safety, now scoped to this invocation's unique name.
    _proj_suffix = os.urandom(4).hex()
    projection_name = (
        f"hybrid_{project_id}_{anchor_record_id}_{_proj_suffix}".replace("-", "_").lower()
    )

    # Build the edge-weight CASE for per-type weights.
    weight_case_parts = []
    for edge_type, weight in GRAPH_EDGE_WEIGHTS.items():
        weight_case_parts.append(f"WHEN '{edge_type}' THEN {weight}")
    weight_case_sql = (
        "CASE type(r) " + " ".join(weight_case_parts)
        + f" ELSE {GRAPH_FALLBACK_DEFAULT_WEIGHT} END"
    )

    edge_union = "|".join(list(GRAPH_EDGE_WEIGHTS.keys()))

    ranked: List[Dict[str, Any]] = []
    _repo = _gds_repo(driver)
    if _repo is None:
        return []
    try:
        with _repo.session() as session:
            # Drop any prior projection with this name.
            session.run(
                f"CALL gds.graph.exists($name) YIELD exists "
                f"WITH exists WHERE exists "
                f"CALL gds.graph.drop($name) YIELD graphName RETURN graphName",
                name=projection_name,
            ).consume()

            # Create the projection with weighted edges.
            # ENC-ISS-265 Problem C: the live instance is Aura Graph Analytics
            # (Sessions-based GDS compute plane), not in-process AuraDB-Pro GDS.
            # AGA requires the caller to pass {memory: '<size>'} (auto-create
            # session) or {sessionId: '<id>'} on every gds.graph.project call.
            # The governed corpus is currently <10k nodes / <50k edges; 2GB is
            # the documented smallest viable session. Subsequent calls within
            # the same query session (gds.graph.exists/drop, gds.pageRank.stream)
            # inherit the session and do NOT need to re-specify memory.
            session.run(
                f"""
                MATCH (src) WHERE src.project_id = $project_id
                OPTIONAL MATCH (src)-[r:{edge_union}]->(tgt)
                WHERE tgt IS NOT NULL AND tgt.project_id = $project_id
                WITH gds.graph.project(
                    $name,
                    src,
                    tgt,
                    {{relationshipProperties: {{weight: {weight_case_sql}, {_GDS_FLOW_WEIGHT_PROPERTY}: coalesce(r.{_GDS_FLOW_WEIGHT_PROPERTY}, 1.0)}}}},
                    {{memory: '2GB'}}
                ) AS g
                RETURN g.graphName
                """,
                name=projection_name,
                project_id=project_id,
            ).consume()

            # Resolve the anchor node id.
            anchor_rec = session.run(
                "MATCH (a) WHERE a.record_id = $rid AND a.project_id = $project_id "
                "RETURN id(a) AS nodeId LIMIT 1",
                rid=anchor_record_id,
                project_id=project_id,
            ).single()
            if anchor_rec is None or anchor_rec.get("nodeId") is None:
                return []

            # ENC-ISS-265 Problem C.2: gds.util.asNode is not supported under
            # the AGA Sessions API surface, and the projection above does not
            # expose record_id as a node property anyway. Return raw (nodeId,
            # score) from pageRank.stream, then resolve record_ids via a
            # single follow-up MATCH that hits the main DB (not the session
            # projection). Preserves score order; one extra roundtrip.
            stream_result = session.run(
                """
                CALL gds.pageRank.stream(
                    $name,
                    {
                        sourceNodes: [$anchorId],
                        dampingFactor: $damping,
                        maxIterations: $maxIter,
                        relationshipWeightProperty: $weightProp
                    }
                )
                YIELD nodeId, score
                RETURN nodeId, score
                ORDER BY score DESC
                LIMIT $limit
                """,
                name=projection_name,
                anchorId=anchor_rec["nodeId"],
                damping=PPR_DAMPING_FACTOR,
                maxIter=PPR_MAX_ITERATIONS,
                weightProp=_GDS_PPR_WEIGHT_PROPERTY,
                limit=top_n,
            )
            node_rows: List[tuple] = [(r.get("nodeId"), float(r.get("score") or 0.0)) for r in stream_result]
            if not node_rows:
                ranked = []
            else:
                node_ids = [nid for nid, _ in node_rows if nid is not None]
                rid_map: Dict[int, str] = {}
                if node_ids:
                    resolved = session.run(
                        "MATCH (n) WHERE id(n) IN $node_ids "
                        "RETURN id(n) AS nodeId, n.record_id AS rid",
                        node_ids=node_ids,
                    )
                    for rec in resolved:
                        rid = rec.get("rid")
                        nid = rec.get("nodeId")
                        if rid and nid is not None:
                            rid_map[nid] = rid
                rank_counter = 0
                for nid, score in node_rows:
                    rid = rid_map.get(nid)
                    if not rid or rid == anchor_record_id:
                        continue
                    rank_counter += 1
                    ranked.append({
                        "record_id": rid,
                        "score": score,
                        "rank": rank_counter,
                    })

            # Clean up projection.
            session.run(
                "CALL gds.graph.drop($name, false) YIELD graphName RETURN graphName",
                name=projection_name,
            ).consume()
    except Exception as exc:
        logger.warning("[WARNING] GDS PPR query failed: %s — falling back to Cypher", exc)
        return []

    return ranked


def _hybrid_graph_ranks_inproc(
    driver,
    project_id: str,
    anchor_record_id: str,
    top_n: int,
) -> List[Dict[str, Any]]:
    """ENC-TSK-S13 (N12): Personalized PageRank by forward push over the cached
    edge-list projection. Returns [] (caller falls back to the Cypher walk) when
    the projection cannot be loaded, the anchor is absent from it, or on any error.
    """
    try:
        proj = inproc_ppr.get_projection(
            driver, project_id, GRAPH_EDGE_WEIGHTS, GRAPH_FALLBACK_DEFAULT_WEIGHT,
            _GDS_FLOW_WEIGHT_PROPERTY,
        )
        if proj is None:
            return []
        return inproc_ppr.push_ppr(
            proj, [anchor_record_id], top_n, alpha=PPR_ALPHA, epsilon=PPR_EPSILON,
        )
    except Exception:
        logger.exception("[ERROR] in-process PPR graph-signal scoring failed")
        return []


def _anchor_degree(driver, project_id: str, anchor_record_id: str) -> int:
    """One count query: relationships of the governed edge types touching the anchor.
    Returns 0 on any failure (treated as a non-hub: the full 3-hop walk)."""
    edge_union = "|".join(list(GRAPH_EDGE_WEIGHTS.keys()))
    try:
        rec = _graph_repo.as_repository(driver).query_one(
            f"MATCH (a)-[r:{edge_union}]-() "
            f"WHERE a.record_id = $rid AND a.project_id = $project_id "
            f"RETURN count(r) AS degree",
            rid=anchor_record_id, project_id=project_id,
        )
        return int(rec["degree"]) if rec is not None else 0
    except _graph_repo.GraphEngineBusy:
        raise      # ENC-TSK-T87-1S: not "0 = not a hub"
    except Exception:
        logger.warning("[WARNING] anchor degree precheck failed for %s", anchor_record_id, exc_info=True)
        return 0


def _walk_fixed_enabled(driver) -> bool:
    """ENC-TSK-T87-1W: GRAPH_WALK_FIXED (1, true, on, yes) AND an engine that is not Neo4j.
    LEAVE OFF: gamma read-compare 51949179744 (evidence 86011da585cf4a2ab8b303855f0ea69d): 19 of 19 anchors equal but the fixed form was SLOWER on every
    one (sum of medians 44,204 ms against 28,175 ms), so by the rule fixed before the run it stays off."""
    if os.environ.get("GRAPH_WALK_FIXED", "").strip().lower() not in ("1", "true", "on", "yes"):
        return False
    return getattr(_graph_repo.as_repository(driver), "engine_name", "neo4j") != "neo4j"


def _walk_fixed_ranks(driver, project_id: str, anchor_record_id: str, top_n: int, max_hops: int) -> List[Dict[str, Any]]:
    """The same candidates and scores as the variable-length walk (falkordb_forms.walk_fixed_cypher: one fixed-length pattern per hop, per endpoint
    record id the sum over its trails of (type weight x flow weight) x decay ^ length), the hops added here, then sorted by score descending (ties by
    record id: the engine's own order for tied scores is not fixed) and cut at ``top_n``."""
    forms = _FORMS()
    repo = _graph_repo.as_repository(driver)
    sums: Dict[str, float] = {}
    try:
        for length in range(1, int(max_hops) + 1):
            for rec in repo.query(forms.walk_fixed_cypher(length), rid=anchor_record_id, project_id=project_id):
                rid = rec.get("rid")
                if not rid:
                    continue
                sums[rid] = sums.get(rid, 0.0) + float(rec.get("score") or 0.0)
    except _graph_repo.GraphEngineBusy:
        raise
    except Exception:
        logger.exception("[ERROR] Cypher fallback graph-signal scoring failed")
        return []
    ordered = sorted(sums.items(), key=lambda kv: (-kv[1], kv[0]))[:int(top_n)]
    return [{"record_id": rid, "score": score, "rank": i} for i, (rid, score) in enumerate(ordered, start=1)]


def _hybrid_graph_ranks_cypher_fallback(
    driver,
    project_id: str,
    anchor_record_id: str,
    top_n: int,
    hop_info: Optional[Dict[str, Any]] = None,
    failures: Optional[set] = None,
) -> List[Dict[str, Any]]:
    """Fallback graph-signal scoring using native Cypher weighted hop sum.

    Approximates PPR by summing per-relationship-type weights across the
    shortest accumulation of hops from the anchor within depth 3. Each
    neighbor's score = Σ hop_weight * decay^distance over all edges reaching
    it from the anchor (capped).
    """
    edge_union = "|".join(list(GRAPH_EDGE_WEIGHTS.keys()))
    # Decay factor across hop distance — mimics the damping behavior of PPR.
    decay = PPR_DAMPING_FACTOR
    # ENC-TSK-S13 (N3): hub safety bound. Only this walk is bounded; GDS is not.
    max_hops = FALLBACK_MAX_HOPS
    if _anchor_degree(driver, project_id, anchor_record_id) > HUB_DEGREE_THRESHOLD:
        max_hops = FALLBACK_HUB_HOPS
    if hop_info is not None:
        hop_info["hop_bound"] = max_hops

    # ENC-TSK-T87-1W: with GRAPH_WALK_FIXED set (off by default) and a function-backed engine, one fixed-length aggregation per hop replaces the one
    # variable-length match below. With the setting off, or on Neo4j, nothing below changes: not one statement.
    if _walk_fixed_enabled(driver):
        return _walk_fixed_ranks(driver, project_id, anchor_record_id, top_n, max_hops)

    # Cypher-side weight CASE for edge types.
    weight_case_parts = []
    for edge_type, weight in GRAPH_EDGE_WEIGHTS.items():
        weight_case_parts.append(f"WHEN '{edge_type}' THEN {weight}")
    weight_case_sql = (
        "CASE type(rel) " + " ".join(weight_case_parts)
        + f" ELSE {GRAPH_FALLBACK_DEFAULT_WEIGHT} END"
    )

    cypher = (
        f"MATCH path = (anchor)-[:{edge_union}*1..{max_hops}]-(neighbor) "
        f"WHERE anchor.record_id = $rid AND anchor.project_id = $project_id "
        f"AND neighbor.project_id = $project_id "
        f"AND neighbor.record_id <> $rid "
        f"WITH neighbor, path, "
        f"  reduce(s = 0.0, rel IN relationships(path) | "
        f"    s + ({weight_case_sql}) * coalesce(rel.{_GDS_FLOW_WEIGHT_PROPERTY}, 1.0)) "
        f"  * ({decay} ^ length(path)) AS path_score "
        f"WITH neighbor.record_id AS rid, sum(path_score) AS score "
        f"RETURN rid, score ORDER BY score DESC LIMIT $limit"
    )
    ranked: List[Dict[str, Any]] = []
    try:
        result = _graph_repo.as_repository(driver).query(
            cypher, rid=anchor_record_id, project_id=project_id, limit=top_n,
        )
        for idx, rec in enumerate(result, start=1):
            rid = rec.get("rid")
            if not rid:
                continue
            ranked.append({
                "record_id": rid,
                "score": float(rec.get("score") or 0.0),
                "rank": idx,
            })
    except _graph_repo.GraphEngineBusy:
        raise      # ENC-TSK-T87-1S
    except Exception:
        logger.exception("[ERROR] Cypher fallback graph-signal scoring failed")
        if failures is not None:
            failures.add("graph")
        return []
    return ranked


# ---------------------------------------------------------------------------
# ENC-FTR-101 (Option B) — pre-materialized standing projection
# ---------------------------------------------------------------------------
# DOC-6EFD5DB32CD8 Rev 11/14 + io field guide DOC-D4CB8048798B. _hybrid_graph_
# ranks_gds provisions a fresh Aura Graph Analytics session (gds.graph.project
# {memory:'2GB'}) on every anchored request (~50s p95). Option B maintains ONE
# standing named projection refreshed OUT OF BAND (single writer:
# _handle_refresh_projection on an EventBridge schedule) so the request path only
# reattaches and runs gds.pageRank.stream against the warm projection.
#
# Defensive contract: the request path NEVER projects. When the projection is
# unconfigured / missing / errors, the warm path returns [] and the caller falls
# back to the existing per-query path (then the Cypher proxy) under the
# _GRAPH_SIGNAL_DEADLINE_S budget. No regression when GDS_STANDING_PROJECTION_
# PREFIX is unset.


def _standing_projection_name(project_id: str) -> str:
    """Stable per-project standing-projection name, or '' when the feature is
    unconfigured (GDS_STANDING_PROJECTION_PREFIX unset)."""
    if not _GDS_STANDING_PROJECTION_PREFIX:
        return ""
    return f"{_GDS_STANDING_PROJECTION_PREFIX}_{project_id}".replace("-", "_").lower()


def _hybrid_graph_ranks_gds_warm(
    driver,
    project_id: str,
    anchor_record_id: str,
    top_n: int,
) -> List[Dict[str, Any]]:
    """Personalized PageRank against the PRE-MATERIALIZED standing projection
    (ENC-FTR-101 Option B). Read-only: reattaches and runs gds.pageRank.stream
    against a projection built out of band — it NEVER calls gds.graph.project,
    so it cannot hit the per-query AGA session-creation cost nor the
    FlightRuntimeException same-graph-name race. Returns [] (so the caller falls
    back to the per-query path) when the projection is unconfigured, absent, or
    on any error. Never raises.
    """
    graph_name = _standing_projection_name(project_id)
    if not graph_name:
        return []
    _repo = _gds_repo(driver)
    if _repo is None:
        return []
    ranked: List[Dict[str, Any]] = []
    try:
        with _repo.session() as session:
            exists_rec = session.run(
                "CALL gds.graph.exists($name) YIELD exists RETURN exists",
                name=graph_name,
            ).single()
            if not exists_rec or not exists_rec.get("exists"):
                return []

            anchor_rec = session.run(
                "MATCH (a) WHERE a.record_id = $rid AND a.project_id = $project_id "
                "RETURN id(a) AS nodeId LIMIT 1",
                rid=anchor_record_id,
                project_id=project_id,
            ).single()
            if anchor_rec is None or anchor_rec.get("nodeId") is None:
                return []

            # Mirror _hybrid_graph_ranks_gds' two-step resolution: stream raw
            # (nodeId, score) from the projection, then resolve record_ids via a
            # follow-up MATCH on the main DB (gds.util.asNode is unsupported under
            # the AGA Sessions surface and the projection carries no record_id).
            stream_result = session.run(
                """
                CALL gds.pageRank.stream(
                    $name,
                    {
                        sourceNodes: [$anchorId],
                        dampingFactor: $damping,
                        maxIterations: $maxIter,
                        relationshipWeightProperty: $weightProp
                    }
                )
                YIELD nodeId, score
                RETURN nodeId, score
                ORDER BY score DESC
                LIMIT $limit
                """,
                name=graph_name,
                anchorId=anchor_rec["nodeId"],
                damping=PPR_DAMPING_FACTOR,
                maxIter=PPR_MAX_ITERATIONS,
                weightProp=_GDS_PPR_WEIGHT_PROPERTY,
                limit=top_n,
            )
            node_rows = [(r.get("nodeId"), float(r.get("score") or 0.0)) for r in stream_result]
            if not node_rows:
                return []

            node_ids = [nid for nid, _ in node_rows if nid is not None]
            rid_map: Dict[int, str] = {}
            if node_ids:
                resolved = session.run(
                    "MATCH (n) WHERE id(n) IN $node_ids "
                    "RETURN id(n) AS nodeId, n.record_id AS rid",
                    node_ids=node_ids,
                )
                for rec in resolved:
                    rid = rec.get("rid")
                    nid = rec.get("nodeId")
                    if rid and nid is not None:
                        rid_map[nid] = rid
            rank_counter = 0
            for nid, score in node_rows:
                rid = rid_map.get(nid)
                if not rid or rid == anchor_record_id:
                    continue
                rank_counter += 1
                ranked.append({"record_id": rid, "score": score, "rank": rank_counter})
    except Exception as exc:
        logger.warning(
            "[WARNING] warm standing-projection PPR failed for %s — falling back: %s",
            graph_name, exc,
        )
        return []
    return ranked


def _refresh_standing_projection(driver, project_id: str) -> Dict[str, Any]:
    """(Re)build the standing named projection for one project (ENC-FTR-101
    Option B, single writer). Invoked OUT OF BAND by _handle_refresh_projection
    — never from the request path — so the FlightRuntimeException
    'already a job running' same-graph-name race (DOC-D4CB8048798B, Concurrency
    Hazards) cannot occur. Drops any prior projection of the same name, projects
    the project's nodes/edges with BOTH a per-type 'weight' and a flow_weight
    property read from each relationship (ENC-TSK-J03 / FTR-108 Ph3), then stamps
    a GdsProjectionMeta marker carrying the
    last-refresh epoch for staleness telemetry (AC-3). Never raises.
    """
    if _GDS_HARD_DISABLED:
        return {"refreshed": False, "reason": "GDS_HARD_DISABLED", "project_id": project_id}
    graph_name = _standing_projection_name(project_id)
    if not graph_name:
        return {"refreshed": False, "reason": "GDS_STANDING_PROJECTION_PREFIX unset", "project_id": project_id}

    weight_case_parts = [f"WHEN '{etype}' THEN {w}" for etype, w in GRAPH_EDGE_WEIGHTS.items()]
    weight_case_sql = (
        "CASE type(r) " + " ".join(weight_case_parts) + f" ELSE {GRAPH_FALLBACK_DEFAULT_WEIGHT} END"
    )
    edge_union = "|".join(list(GRAPH_EDGE_WEIGHTS.keys()))
    result: Dict[str, Any] = {"project_id": project_id, "graph_name": graph_name}
    _repo = _gds_repo(driver)
    if _repo is None:
        return {"refreshed": False, "reason": "UNSUPPORTED_ON_ENGINE", "project_id": project_id}
    try:
        with _repo.session() as session:
            # Drop any prior projection of this name (idempotent rebuild). Meta
            # marker nodes are excluded from the projection node set below.
            session.run(
                "CALL gds.graph.exists($name) YIELD exists "
                "WITH exists WHERE exists "
                "CALL gds.graph.drop($name) YIELD graphName RETURN graphName",
                name=graph_name,
            ).consume()

            proj = session.run(
                f"""
                MATCH (src) WHERE src.project_id = $project_id AND NOT src:{_GDS_PROJECTION_META_LABEL}
                OPTIONAL MATCH (src)-[r:{edge_union}]->(tgt)
                WHERE tgt IS NOT NULL AND tgt.project_id = $project_id
                WITH gds.graph.project(
                    $name,
                    src,
                    tgt,
                    {{relationshipProperties: {{weight: {weight_case_sql}, {_GDS_FLOW_WEIGHT_PROPERTY}: coalesce(r.{_GDS_FLOW_WEIGHT_PROPERTY}, 1.0)}}}},
                    {{memory: $memory}}
                ) AS g
                RETURN g.graphName AS graphName, g.nodeCount AS nodeCount, g.relationshipCount AS relationshipCount
                """,
                name=graph_name,
                project_id=project_id,
                memory=_GDS_SESSION_MEMORY,
            ).single()
            if proj is not None:
                result["node_count"] = proj.get("nodeCount")
                result["relationship_count"] = proj.get("relationshipCount")

            # Stamp the last-refresh marker for staleness telemetry (AC-3).
            session.run(
                f"MERGE (m:{_GDS_PROJECTION_META_LABEL} {{name: $name}}) "
                f"SET m.last_refresh = datetime(), m.last_refresh_epoch_ms = timestamp(), "
                f"m.weight_property = $weight_prop",
                name=graph_name,
                weight_prop=_GDS_WEIGHT_PROPERTY,
            ).consume()
        result["refreshed"] = True
        logger.info(
            "[SUCCESS] ENC-FTR-101 standing projection %s refreshed (nodes=%s, rels=%s)",
            graph_name, result.get("node_count"), result.get("relationship_count"),
        )
    except Exception as exc:
        logger.exception("[ERROR] standing projection refresh failed for %s", graph_name)
        result["refreshed"] = False
        result["error"] = str(exc)
    return result


def _standing_projection_status(driver, project_id: str) -> Dict[str, Any]:
    """Standing-projection existence + last-refresh age for health/observability
    (ENC-FTR-101 AC-3). Never raises."""
    graph_name = _standing_projection_name(project_id)
    status: Dict[str, Any] = {"configured": bool(graph_name), "name": graph_name or None}
    if not graph_name:
        return status
    _repo = _gds_repo(driver)
    if _repo is None:
        status.update({"exists": False, "reason": "UNSUPPORTED_ON_ENGINE"})
        return status
    try:
        with _repo.session() as session:
            exists_rec = session.run(
                "CALL gds.graph.exists($name) YIELD exists RETURN exists",
                name=graph_name,
            ).single()
            status["exists"] = bool(exists_rec and exists_rec.get("exists"))
            meta = session.run(
                f"MATCH (m:{_GDS_PROJECTION_META_LABEL} {{name: $name}}) "
                f"RETURN m.last_refresh AS last_refresh, m.last_refresh_epoch_ms AS lr_ms, "
                f"timestamp() AS now_ms",
                name=graph_name,
            ).single()
            if meta and meta.get("lr_ms") is not None:
                lr = meta.get("last_refresh")
                status["last_refresh"] = str(lr) if lr is not None else None
                age = max(0, int((meta.get("now_ms") - meta.get("lr_ms")) // 1000))
                status["age_seconds"] = age
                status["stale"] = age > _GDS_PROJECTION_MAX_AGE_S
            else:
                status["last_refresh"] = None
                status["stale"] = True
            status["max_age_seconds"] = _GDS_PROJECTION_MAX_AGE_S
    except Exception as exc:
        logger.warning("[WARNING] standing projection status probe failed: %s", exc)
        status["error"] = str(exc)
    return status


def _handle_refresh_projection(event: Dict) -> Dict[str, Any]:
    """Out-of-band standing-projection refresh entrypoint (ENC-FTR-101 Option B).
    Invoked by an EventBridge scheduled rule or a direct Lambda invoke (single
    writer); NOT exposed on the public API Gateway route. Refreshes
    event['project_ids'] (list) or event['project_id'] (str), defaulting to the
    health-probe project.
    """
    driver = _ensure_live_driver(_get_neo4j_driver())
    if driver is None:
        return {"ok": False, "error": "neo4j driver unavailable after rebuild attempt"}
    project_ids = event.get("project_ids") or [event.get("project_id") or _HEALTH_PROBE_PROJECT]
    results = [_refresh_standing_projection(driver, pid) for pid in project_ids]
    return {"ok": all(r.get("refreshed") for r in results), "results": results}


def _handle_feed_selection(event: Dict) -> Dict[str, Any]:
    """ENC-TSK-M39 out-of-band OpenSearch feed-selection entrypoint.

    Invoked directly by feed_query_lambda (event carries
    action='feed_selection') to get the top-N most-recently-updated record IDs
    per (project_id, record_type) from the records_read OpenSearch alias --
    feed_query is not VPC-attached, so it proxies through this already
    VPC-attached function rather than reaching OpenSearch itself. NOT exposed
    on the public API Gateway route; no Neo4j driver involved.
    """
    project_ids = event.get("project_ids") or []
    caps = event.get("caps") or {}
    if not isinstance(project_ids, list) or not project_ids or not isinstance(caps, dict) or not caps:
        return {"ok": False, "error": "project_ids (non-empty list) and caps (non-empty dict) are required"}
    # ENC-TSK-M76: optional upstream page-cap mode. When feed_query passes
    # page_size, each sub-query fetches page_size+1 hits WITH updated_at (and
    # an optional updated_at<=before range bound for deep pages) so feed_query
    # can hydrate ONLY the page instead of the whole corpus. Absent page_size
    # this is byte-identical to the ENC-TSK-M39 legacy selection.
    raw_page_size = event.get("page_size")
    page_size: Optional[int] = None
    if isinstance(raw_page_size, int) and raw_page_size > 0:
        page_size = raw_page_size
    before = event.get("before")
    before = str(before) if before else None
    selection, error = opensearch_keyword.feed_selection_msearch(
        project_ids, caps, page_size=page_size, before=before
    )
    if error:
        return {"ok": False, "error": error}
    return {"ok": True, "selection": selection}


def _flow_weight_refresh_enabled() -> bool:
    """ENC-TSK-S14 (N4, DOC-F08AE0127D4E section 10 D-B): FLOW_WEIGHT_REFRESH_ENABLED
    kill switch. Env var wins when set; otherwise the code default is keyed on the
    environment: gamma ("-gamma" function name / ENVIRONMENT_SUFFIX) true, prod false."""
    raw = os.environ.get("FLOW_WEIGHT_REFRESH_ENABLED")
    if raw is not None and raw.strip():
        return raw.strip().lower() in ("1", "true", "yes", "on")
    fn = os.environ.get("AWS_LAMBDA_FUNCTION_NAME", "")
    suffix = os.environ.get("ENVIRONMENT_SUFFIX", "")
    return fn.endswith("-gamma") or suffix == "-gamma"


def _handle_refresh_flow_weight(event: Dict) -> Dict[str, Any]:
    """ENC-FTR-108 Ph2 (ENC-TSK-J02) out-of-band flow_weight refresh entrypoint.
    Mirrors _handle_refresh_projection's contract: invoked by an EventBridge
    scheduled/wave-close rule or a direct Lambda invoke carrying
    action='refresh_flow_weight' (dispatched in lambda_handler below); NOT
    exposed on the public API Gateway route. Delegates to flow_weight_refresh.
    run_refresh, which reads FTR-082's existing edge_participation telemetry
    from S3 and writes the Tero current-reinforcement law onto existing
    relationships in batched, watermarked Cypher. See flow_weight_refresh.py
    for the full design (delta/mu defaults, watermark storage, idempotency).
    """
    if not _flow_weight_refresh_enabled():
        logger.info("[INFO] refresh_flow_weight noop: FLOW_WEIGHT_REFRESH_ENABLED=false")
        return {"status": "noop", "reason": "FLOW_WEIGHT_REFRESH_ENABLED=false"}
    try:
        import flow_weight_refresh as _fwr
    except Exception:
        logger.exception("[ERROR] flow_weight_refresh module unavailable")
        return {"ok": False, "error": "flow_weight_refresh module unavailable"}
    driver = _ensure_live_driver(_get_neo4j_driver())
    if driver is None:
        return {"ok": False, "error": "neo4j driver unavailable after rebuild attempt"}
    return _fwr.run_refresh(driver, _get_s3(), event)


def _handle_publish_graph_health(event: Dict) -> Dict[str, Any]:
    """ENC-TSK-K43 (B66 Ph5, gamma re-delivery of ENC-TSK-C10) out-of-band
    Fiedler lambda-2 GraphHealth metric publisher entrypoint. Mirrors
    _handle_refresh_projection's/_handle_refresh_flow_weight's contract:
    invoked by an EventBridge scheduled rule or a direct Lambda invoke
    carrying action='publish_graph_health' (dispatched in lambda_handler
    below); NOT exposed on the public API Gateway route. Delegates to
    graph_health_metric, which computes lambda2 exclusively via the existing
    FTR-088 _query_laplacian CSR/Fiedler path (ISS-465: no GDS projection —
    see graph_health_metric.py module docstring) and publishes it to the
    Enceladus/GraphHealth CloudWatch namespace.
    """
    try:
        import graph_health_metric as _ghm
    except Exception:
        logger.exception("[ERROR] graph_health_metric module unavailable")
        return {"ok": False, "error": "graph_health_metric module unavailable"}
    return _ghm.handle_publish_graph_health(
        event,
        get_driver_fn=lambda: _ensure_live_driver(_get_neo4j_driver()),
        get_cloudwatch_fn=_get_cloudwatch,
        query_laplacian_fn=_query_laplacian,
        get_secondary_fn=_fiedler_secondary_repository,
    )


FIEDLER_COMPARE_BUDGET_DEFAULT_S = 25.0  # ENC-TSK-T85-0D: see _fiedler_secondary_repository and test_fiedler_two_engine_t85_0d


def _fiedler_secondary_repository():
    """ENC-TSK-T85-0D: the second engine for the Fiedler comparison, or None. On only at stage dual-write (the
    template's stage) or with GRAPH_STATS_COMPARE=on, like graph_health_metrics' counts. The comparison walks the
    graph breadth first (many reads), so it has its own budget, FIEDLER_COMPARE_BUDGET_S (default
    FIEDLER_COMPARE_BUDGET_DEFAULT_S = 25 s); the caller, graph_health_metrics, invokes this function once with a read timeout of
    75 s inside its own 120 s limit, and a test holds the numbers together. Each read still times out after 8 s, never retried."""
    if (os.environ.get("GRAPH_ENGINE") or "").strip().lower() == "falkordb":
        # This function's own engine is FalkorDB (the stage, or a reader flip): a "second engine" would be the same graph, so no comparison is
        # made and none can read as agreement, even with GRAPH_STATS_COMPARE=on.
        logger.info("[INFO] Fiedler comparison not made: this function already reads FalkorDB (GRAPH_ENGINE=falkordb)")
        return None
    stage_on = (os.environ.get("GRAPH_ENGINE") or "").strip().lower() == "dual-write"
    if not stage_on and (os.environ.get("GRAPH_STATS_COMPARE") or "off").strip().lower() not in ("on", "true", "1"):
        return None
    try:
        return _graph_repo.function_read_repository_from_env("FIEDLER_COMPARE_BUDGET_S", FIEDLER_COMPARE_BUDGET_DEFAULT_S)
    except Exception:  # noqa: BLE001
        logger.exception("[ERROR] Fiedler comparison: second engine unavailable")
        return None


# ENC-TSK-S12 (N5c, ruling P103-R4): the keyword signal queries the sibling fulltext index
# over title, intent and description with Lucene per-field boosts. The title-only index is
# kept as the first fallback; per-token title CONTAINS is the last resort.
KEYWORD_FULLTEXT_TITLE_INDEX = "governed_record_title_ft"
KEYWORD_FULLTEXT_INDEX = os.environ.get("KEYWORD_FULLTEXT_INDEX", "governed_record_text_ft")
KEYWORD_FIELD_BOOSTS = (("title", 3), ("intent", 2), ("description", 1))
_LUCENE_SPECIAL = set('+-&|!(){}[]^"~*?:\\/')


def _lucene_escape(token: str) -> str:
    """Escape Lucene query syntax characters in a single token; neutralise bare AND/OR/NOT."""
    esc = "".join("\\" + c if c in _LUCENE_SPECIAL else c for c in token)
    return esc.lower()


_KW_LOCK = threading.Lock()
_KW_STATE: Dict[str, Any] = {"index": None, "checked_at": 0.0}
_KW_REFRESH_S = max(60, int(os.environ.get("KEYWORD_INDEX_REFRESH_S", "300")))
_KW_LOAD_CYPHER = (
    "MATCH (n) WHERE n.record_id IS NOT NULL AND ("
    + " OR ".join(f"n:{lb}" for lb in _keyword_scorer.INDEXED_LABELS) + ") "
    "{since}"
    "RETURN n.record_id AS rid, n.project_id AS project_id, labels(n) AS labels, "
    "n.title AS title, n.intent AS intent, n.description AS description, n.updated_at AS updated_at"
)

# ENC-TSK-T87-0O: on the function-backed engine the cold load is read a page of nodes at a time by engine node id (unique; the
# record id is not: a few ids sit on two nodes). Page size: the projected text of one row is at most 1,000 (intent) + 2,000
# (description) characters plus a title, so 500 rows are about 1.7 MB at worst, below half of the 6 MB invoke reply; a page whose
# reply passes 2 MB halves the next page. Neo4j keeps the statement above, byte for byte.
_KW_LOAD_PAGE_CYPHER = (
    "MATCH (n) WHERE n.record_id IS NOT NULL AND ("
    + " OR ".join(f"n:{lb}" for lb in _keyword_scorer.INDEXED_LABELS) + ") "
    "{since}AND id(n) >= $after "
    "RETURN id(n) AS eid, n.record_id AS rid, n.project_id AS project_id, labels(n) AS labels, "
    "n.title AS title, n.intent AS intent, n.description AS description, n.updated_at AS updated_at "
    "ORDER BY eid LIMIT $page"
)
_KW_LOAD_PAGE_ROWS = 1000            # the first page; the next ones are sized from the bytes per row the function reported (below)
_KW_LOAD_PAGE_MAX_ROWS = 2500
_KW_LOAD_PAGE_MIN_ROWS = 50
_KW_LOAD_PAGE_BYTES = 4_500_000       # ENC-TSK-T87-1V: a page's reply stays under this (the function's own refusal is at 5.5 MB)
_KW_LOAD_PAGE_FILL = 0.8              # a page is sized to fill this share of that, by the largest bytes per row seen so far


def _kw_load_rows(repo, since: Any = None) -> List[Any]:
    """The rows of the keyword index load: one statement on Neo4j, pages by node id on the function engine.

    ENC-TSK-T87-1V: the same rows in far fewer pages. Pages of 500 rows (about 15 sequential reads per cold container) read a reply of a few
    hundred KB each; a page now takes as many rows as fit the reply size rule: the first one 1,000, the next ones sized from the bytes per
    row of the pages read so far (the largest seen, so a run of long descriptions shrinks the next page), never over ENGINE row cap - 1.
    A page the function refuses as too large is read again at half the rows. The statement, its order and the cursor are unchanged."""
    fe = _graph_repo.function_engine_of(repo)
    if fe is None:
        if since:
            return repo.query(_KW_LOAD_CYPHER.format(since="AND n.updated_at > $since "), since=since)
        return repo.query(_KW_LOAD_CYPHER.format(since=""))
    cap = fe.result_cap()
    limit = min(_KW_LOAD_PAGE_MAX_ROWS, cap - 1) if cap else _KW_LOAD_PAGE_MAX_ROWS
    page = min(_KW_LOAD_PAGE_ROWS, limit)
    text = _KW_LOAD_PAGE_CYPHER.format(since="AND n.updated_at > $since " if since else "")
    params: Dict[str, Any] = {"since": since} if since else {}
    rows: List[Any] = []
    after = 0
    row_bytes = 0.0
    while True:
        used = page
        try:
            batch = fe.query(text, dict(params, after=after, page=used), read_only=True)
        except _graph_repo.GraphReplyTooLarge:
            if used <= _KW_LOAD_PAGE_MIN_ROWS:
                raise
            page = max(_KW_LOAD_PAGE_MIN_ROWS, used // 2)
            continue
        rows.extend(batch)
        if len(batch) < used:
            return rows
        after = int(batch[-1]["eid"]) + 1   # ">=" and a start of 0: "id(x) > negative" wraps on FalkorDB
        row_bytes = max(row_bytes, fe.last_response_bytes / max(len(batch), 1))
        if row_bytes > 0:
            page = int(max(_KW_LOAD_PAGE_MIN_ROWS, min(limit, (_KW_LOAD_PAGE_BYTES * _KW_LOAD_PAGE_FILL) // row_bytes)))


def _keyword_index(repo) -> "_keyword_scorer.KeywordIndex":
    """The in-memory keyword term index (ENC-TSK-T83-0I): built at cold start from the records the
    function already reads, then refreshed at most every KEYWORD_INDEX_REFRESH_S seconds by
    re-reading only nodes whose updated_at is newer than the newest one indexed. Deleted nodes
    leave the index at the next cold start. No table, bucket or schedule is added."""
    now = time.time()
    idx = _KW_STATE["index"]
    if idx is not None and (now - _KW_STATE["checked_at"]) < _KW_REFRESH_S:
        return idx
    with _KW_LOCK:
        idx = _KW_STATE["index"]
        if idx is not None and (time.time() - _KW_STATE["checked_at"]) < _KW_REFRESH_S:
            return idx
        if idx is None:
            rows = _kw_load_rows(repo)
            base: Dict[str, Any] = {}
        else:
            since = idx.max_updated_at
            rows = _kw_load_rows(repo, since) if since else []
            base = dict(idx.rows)
        changed = 0
        for r in rows:
            rid = r.get("rid")
            if rid:
                # One row per record id. Aura holds a few ids on two nodes (finding for the load step,
                # ENC-TSK-T85): the node with the newer updated_at wins; on a tie the first row read wins.
                prev = base.get(rid)
                if prev is not None and str(prev.get("updated_at") or "") >= str(r.get("updated_at") or ""):
                    continue
                base[rid] = {k: r.get(k) for k in ("project_id", "labels", "title", "intent", "description",
                                                  "updated_at")}
                changed += 1
        if idx is None or changed:
            idx = _keyword_scorer.KeywordIndex(base)
            _KW_STATE["index"] = idx
        _KW_STATE["checked_at"] = time.time()
        return idx


def _keyword_ranks_inprocess(repo, project_id: str, query_text: str, top_n: int,
                             label: str, timings: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    t0 = time.perf_counter()
    try:
        hits = _keyword_index(repo).search(query_text, project_id, label=label or None, limit=top_n)
    except _graph_repo.GraphEngineBusy:
        raise      # ENC-TSK-T87-1S: a refused index page read is not "no keyword hits"
    except Exception:
        logger.exception("[ERROR] in-process keyword scoring failed")
        return []
    out = [{"record_id": rid, "score": float(sc), "rank": i} for i, (rid, sc) in enumerate(hits, start=1)]
    if timings is not None:
        timings.update(keyword_fulltext_ms=_ms_since(t0), keyword_fallback_ms=0, keyword_rows=len(out))
    return out


def _hybrid_keyword_ranks(
    driver,
    project_id: str,
    query_text: str,
    top_n: int,
    record_type_filter: Optional[str] = None,
    timings: Optional[Dict[str, Any]] = None,
    failures: Optional[set] = None,
) -> List[Dict[str, Any]]:
    """Keyword signal over title, intent and description (ENC-TSK-S12 / N5c).

    ENC-TSK-S20: when ``timings`` is given it receives keyword_fulltext_ms (time in the
    fulltext index attempts), keyword_fallback_ms (time in the per-token CONTAINS
    fallback) and keyword_rows (rows returned).

    Primary path: ``db.index.fulltext.queryNodes`` on ``KEYWORD_FULLTEXT_INDEX``
    (default ``governed_record_text_ft``) with Lucene field boosts title^3,
    intent^2, description^1. Fallbacks, in order: the title-only index
    ``governed_record_title_ft`` (plain query), then per-token title CONTAINS.
    Each fallback fires when the previous index is absent or errors.
    """
    if not query_text:
        return []

    label_filter = ""
    label = ""
    if record_type_filter:
        label_map = {
            "task": "Task",
            "issue": "Issue",
            "feature": "Feature",
            "plan": "Plan",
            "lesson": "Lesson",
            "document": "Document",
            "recipe": "Recipe",  # DVP-TSK-968
            "recipe_run": "RecipeRun",  # DVP-TSK-968
        }
        label = label_map.get(record_type_filter.lower())
        if label:
            label_filter = f":{label}"

    # ENC-ISS-310 / ENC-TSK-G97: tokenize the query instead of matching the whole
    # phrase. The previous `field CONTAINS toLower($q)` over the entire query string
    # only matched when a field contained the full phrase verbatim, so keyword recall
    # collapsed to zero for multi-word topic queries. Split into tokens and score each
    # node by per-token field-weighted CONTAINS (title 3 / intent 2 / description 1),
    # summed across tokens so records matching more terms rank higher.
    tokens: List[str] = []
    _seen_tokens = set()
    for _tok in query_text.lower().split():
        _tok = _tok.strip()
        if len(_tok) < 2 or _tok in _seen_tokens:
            continue
        _seen_tokens.add(_tok)
        tokens.append(_tok)
    if not tokens:
        return []

    # ENC-TSK-T83-0I: engines without a native fulltext index rank on our side (BM25F, DOC-137DC2ABDA6F).
    _repo = _graph_repo.as_repository(driver)
    if getattr(_repo, "engine_name", "neo4j") != "neo4j":
        return _keyword_ranks_inprocess(_repo, project_id, query_text, top_n, label, timings)

    ft_plain = " OR ".join(_lucene_escape(t) for t in tokens)
    ft_boosted = " OR ".join(f"{field}:({ft_plain})^{boost}" for field, boost in KEYWORD_FIELD_BOOSTS)
    # (index, query): the title-only index has no intent/description fields, so it gets the plain query.
    ft_attempts = [
        (KEYWORD_FULLTEXT_INDEX, ft_plain if KEYWORD_FULLTEXT_INDEX == KEYWORD_FULLTEXT_TITLE_INDEX else ft_boosted)
    ]
    if KEYWORD_FULLTEXT_INDEX != KEYWORD_FULLTEXT_TITLE_INDEX:
        ft_attempts.append((KEYWORD_FULLTEXT_TITLE_INDEX, ft_plain))
    ft_cypher = (
        "CALL db.index.fulltext.queryNodes($index_name, $ft_query) YIELD node, score "
        "WHERE node.project_id = $project_id "
        "AND ($label IS NULL OR $label IN labels(node)) "
        "RETURN node.record_id AS rid, score ORDER BY score DESC LIMIT $limit"
    )
    cypher = (
        f"MATCH (n{label_filter}) "
        "WHERE n.project_id = $project_id "
        "AND ANY(t IN $tokens WHERE toLower(coalesce(n.title, '')) CONTAINS t) "
        "WITH n, reduce(s = 0.0, t IN $tokens | s "
        "  + (CASE WHEN toLower(coalesce(n.title, '')) CONTAINS t THEN 3.0 ELSE 0.0 END) "
        ") AS score "
        "WHERE score > 0.0 "
        "RETURN n.record_id AS rid, score ORDER BY score DESC LIMIT $limit"
    )

    def _collect(result) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for idx, rec in enumerate(result, start=1):
            rid = rec.get("rid")
            if not rid:
                continue
            out.append({
                "record_id": rid,
                "score": float(rec.get("score") or 0.0),
                "rank": idx,
            })
        return out

    def _note(**fields: Any) -> None:
        if timings is not None:
            timings.update(fields)

    _kt0 = time.perf_counter()
    try:
        with _graph_repo.as_repository(driver).session() as session:
            for index_name, ft_query in ft_attempts:
                try:
                    _rows = _collect(session.run(
                        ft_cypher,
                        index_name=index_name,
                        ft_query=ft_query,
                        project_id=project_id,
                        label=label or None,
                        limit=top_n,
                    ))
                    _note(keyword_fulltext_ms=_ms_since(_kt0), keyword_fallback_ms=0,
                          keyword_rows=len(_rows))
                    return _rows
                except _graph_repo.GraphEngineBusy:
                    raise      # ENC-TSK-T87-1S
                except Exception:
                    logger.warning(
                        "[INFO] fulltext keyword index %s unavailable; trying next fallback",
                        index_name,
                        exc_info=True,
                    )
            _kt1 = time.perf_counter()
            _ft_ms = int((_kt1 - _kt0) * 1000)
            result = session.run(cypher, project_id=project_id, tokens=tokens, limit=top_n)
            _rows = _collect(result)
            _note(keyword_fulltext_ms=_ft_ms, keyword_fallback_ms=_ms_since(_kt1),
                  keyword_rows=len(_rows))
            return _rows
    except _graph_repo.GraphEngineBusy:
        raise      # ENC-TSK-T87-1S
    except Exception:
        logger.exception("[ERROR] keyword signal scoring failed")
        if failures is not None:
            failures.add("keyword")
        return []


def _rrf_fuse(
    signals: Dict[str, List[Dict[str, Any]]],
    k: int = RRF_K,
) -> List[Dict[str, Any]]:
    """Reciprocal Rank Fusion across named signals.

    Each signal contributes 1/(k + rank) to a record's fused score. Records
    not present in a signal contribute 0 from that signal (no-contribution).
    Returns a sorted list of {record_id, fused_score, per_signal_ranks} dicts.
    """
    fused: Dict[str, Dict[str, Any]] = {}
    for signal_name, items in signals.items():
        for item in items:
            rid = item.get("record_id")
            rank = item.get("rank")
            if not rid or rank is None:
                continue
            entry = fused.setdefault(
                rid,
                {
                    "record_id": rid,
                    "fused_score": 0.0,
                    "per_signal_ranks": {},
                    "per_signal_scores": {},
                },
            )
            entry["fused_score"] += 1.0 / (k + rank)
            entry["per_signal_ranks"][signal_name] = rank
            entry["per_signal_scores"][signal_name] = item.get("score")
    ordered = sorted(fused.values(), key=lambda d: d["fused_score"], reverse=True)
    for idx, item in enumerate(ordered, start=1):
        item["fused_rank"] = idx
    return ordered


def _fetch_nodes_by_record_ids(
    driver,
    project_id: str,
    record_ids: List[str],
) -> Dict[str, Dict[str, Any]]:
    """Bulk-fetch full node payloads for a list of record_ids. Single query."""
    if not record_ids:
        return {}
    cypher = (
        "MATCH (n) WHERE n.project_id = $project_id "
        # ENC-TSK-I07 (Dedup P3): retire superseded records from active retrieval.
        # A superseded duplicate must not surface alongside (or compete for
        # precision@1 with) its canonical. `superseded_by` is set only on
        # superseded nodes (graph_sync NODE_PROPERTIES); audit access is via a
        # direct record fetch, not retrieval. Reversible: un-supersession clears
        # the property and the node becomes retrieval-eligible again.
        "AND n.superseded_by IS NULL "
        "AND n.record_id IN $rids RETURN n"
    )
    out: Dict[str, Dict[str, Any]] = {}
    # ENC-TSK-V41-0B: nothing is caught here: candidates whose nodes cannot be read are a failed search, not an empty one.
    for rec in _graph_repo.as_repository(driver).query(cypher, project_id=project_id, rids=record_ids):
        nd = _node_to_dict(rec["n"], include_embedding=True)
        rid = nd.get("record_id")
        if rid:
            out[rid] = nd
    return out


def _apply_fsrs_t3_filter(
    nodes: List[Dict[str, Any]],
    include_below_threshold: bool,
    t3: float = FSRS_T3_THRESHOLD,
) -> List[Dict[str, Any]]:
    """Suppress Lessons with stability < T3 unless include_below_threshold.

    Reads `stability` when present (canonical FSRS-6 field); falls back to
    `resonance_score` (pre-FSRS-6 Lesson convention, per LSN-029). Tags each
    Lesson node with a `_below_t3` marker so callers can see what was
    filtered.
    """
    if include_below_threshold:
        # Still tag the nodes so the caller can distinguish.
        for node in nodes:
            labels = node.get("_labels") or []
            if "Lesson" in labels:
                s = node.get("stability")
                if s is None:
                    s = node.get("resonance_score")
                node["_fsrs_stability"] = s
                node["_below_t3"] = bool(s is not None and float(s) < t3)
        return nodes

    filtered: List[Dict[str, Any]] = []
    for node in nodes:
        labels = node.get("_labels") or []
        if "Lesson" in labels:
            s = node.get("stability")
            if s is None:
                s = node.get("resonance_score")
            try:
                s_val = float(s) if s is not None else None
            except (TypeError, ValueError):
                s_val = None
            node["_fsrs_stability"] = s_val
            if s_val is not None and s_val < t3:
                node["_below_t3"] = True
                continue
            node["_below_t3"] = False
        filtered.append(node)
    return filtered


# ---------------------------------------------------------------------------
# ENC-FTR-082 Phase A — Pathway telemetry (AC-1), edge participation (AC-10)
# ---------------------------------------------------------------------------

# Edge types eligible for pathway reconstruction: the same weighted topology the
# graph signal walks — NOT the telemetry edges themselves (PATHWAY_TRAVERSED is
# intentionally absent from GRAPH_EDGE_WEIGHTS so it is never reconstructed here).
_PATHWAY_WALK_EDGE_UNION = "|".join(GRAPH_EDGE_WEIGHTS.keys())


# ENC-TSK-S02 (PLN-103 W0.1 / N2): per-signal telemetry for the hybrid
# `graphsearch_query` audit line. `_query_hybrid` fills a private per-thread dict
# that `_graphsearch_audit_record` consumes, so the response body is unchanged.
_HYBRID_TELEMETRY = threading.local()
_HYBRID_TELEMETRY_FIELDS = (
    "vector_ms", "graph_ms", "keyword_ms", "facets_ms", "pathway_ms",
    "graph_candidates", "keyword_candidates", "graph_algorithm",
    "pathway_status", "query_hash",
    "hop_bound",  # ENC-TSK-S13 (N3): Cypher-fallback walk depth (2 for a hub anchor, else 3)
)


# ENC-TSK-S10: which path produced the vector query embedding (additive audit field).
_HYBRID_TELEMETRY_FIELDS = _HYBRID_TELEMETRY_FIELDS + ("vector_source",)
# ENC-TSK-S20: keyword sub-timers (0 unless the Neo4j keyword arm ran).
_HYBRID_TELEMETRY_FIELDS = _HYBRID_TELEMETRY_FIELDS + (
    "keyword_fulltext_ms", "keyword_fallback_ms", "keyword_rows",
)

# ENC-TSK-S19 (PLN-103 N15): non-signal stage timers (additive audit fields).
_HYBRID_TELEMETRY_FIELDS = _HYBRID_TELEMETRY_FIELDS + (
    "preflight_ms", "node_fetch_ms", "rank_cpu_ms", "emit_ms",
)


# ENC-TSK-S19 (PLN-103 N15): fire-and-forget telemetry emits. A module-level
# single-worker daemon thread drains a bounded queue (64); a full queue drops the
# emit with a log line and worker exceptions are swallowed + logged, so telemetry
# is best-effort and never delays or fails a response. NOTE: Lambda may freeze
# background threads once the response returns. To keep that acceptable the next
# hybrid invocation calls _flush_async_emits() first, which (when the last enqueue
# was long enough ago that the worker was probably frozen) briefly waits for the
# thawed worker to drain what is pending. Anything still lost on container
# recycle is accepted: telemetry is best-effort.
ASYNC_EMIT_QUEUE_MAX = 64
ASYNC_EMIT_FLUSH_TIMEOUT_S = 0.25
ASYNC_EMIT_FLUSH_IDLE_S = 2.0
_ASYNC_EMIT_QUEUE: "queue.Queue" = queue.Queue(maxsize=ASYNC_EMIT_QUEUE_MAX)
_async_emit_worker: Optional[threading.Thread] = None
_async_emit_lock = threading.Lock()
_async_emit_last_enqueue = 0.0


def _async_emit_loop() -> None:
    while True:
        fn, args, kwargs = _ASYNC_EMIT_QUEUE.get()
        try:
            fn(*args, **kwargs)
        except Exception:
            logger.exception("[ERROR] async telemetry emit failed (suppressed)")
        finally:
            _ASYNC_EMIT_QUEUE.task_done()


def _emit_async(fn, *args, **kwargs) -> bool:
    """Enqueue fn(*args, **kwargs) on the background emitter. True if queued."""
    global _async_emit_worker, _async_emit_last_enqueue
    try:
        with _async_emit_lock:
            if _async_emit_worker is None or not _async_emit_worker.is_alive():
                _async_emit_worker = threading.Thread(
                    target=_async_emit_loop, name="graphsearch-emit", daemon=True)
                _async_emit_worker.start()
        _ASYNC_EMIT_QUEUE.put_nowait((fn, args, kwargs))
        _async_emit_last_enqueue = time.time()
        return True
    except queue.Full:
        logger.warning("[WARNING] async telemetry queue full (%d); emit dropped", ASYNC_EMIT_QUEUE_MAX)
        return False
    except Exception:
        logger.exception("[ERROR] async telemetry enqueue failed (suppressed)")
        return False


def _flush_async_emits(timeout_s: Optional[float] = None) -> None:
    """Give a possibly-thawed worker a bounded chance to drain pending emits."""
    if _ASYNC_EMIT_QUEUE.unfinished_tasks == 0:
        return
    timeout_s = ASYNC_EMIT_FLUSH_TIMEOUT_S if timeout_s is None else timeout_s
    deadline = time.time() + timeout_s
    while _ASYNC_EMIT_QUEUE.unfinished_tasks and time.time() < deadline:
        time.sleep(0.005)


def _emit_hybrid_telemetry_async(record_fn, trace_kwargs: Dict[str, Any]) -> None:
    """Build the pathway record synchronously (cheap, snapshots inputs) and ship
    the S3 put + stigmergic trace on the background worker. Sets emit_ms to the
    enqueue cost only."""
    _t0 = time.perf_counter()
    try:
        record = record_fn()

        def _run() -> None:
            _emit_pathway_telemetry(record)
            _maybe_emit_stigmergic_trace(**trace_kwargs)

        _emit_async(_run)
    except Exception:
        logger.exception("[ERROR] hybrid telemetry enqueue failed (suppressed)")
    _hybrid_telemetry_set(emit_ms=_ms_since(_t0))


def _hybrid_telemetry_begin(query_hash: str = "") -> Dict[str, Any]:
    tel: Dict[str, Any] = {
        "vector_ms": 0, "graph_ms": 0, "keyword_ms": 0, "facets_ms": 0,
        "pathway_ms": 0, "graph_candidates": 0, "keyword_candidates": 0,
        "graph_algorithm": "unavailable", "pathway_status": "skipped",
        "query_hash": query_hash,
        "preflight_ms": 0, "node_fetch_ms": 0, "rank_cpu_ms": 0, "emit_ms": 0,
        "keyword_fulltext_ms": 0, "keyword_fallback_ms": 0, "keyword_rows": 0,
    }
    _HYBRID_TELEMETRY.current = tel
    return tel


def _hybrid_telemetry_set(**fields: Any) -> None:
    tel = getattr(_HYBRID_TELEMETRY, "current", None)
    if tel is not None:
        tel.update(fields)


def _hybrid_telemetry_take() -> Dict[str, Any]:
    """Pop this thread's telemetry (never leaks into a later request)."""
    tel = getattr(_HYBRID_TELEMETRY, "current", None)
    _HYBRID_TELEMETRY.current = None
    if tel is None:
        tel = {}
    return {k: tel.get(k) for k in _HYBRID_TELEMETRY_FIELDS}


def _ms_since(t0: float) -> int:
    return int((time.perf_counter() - t0) * 1000)


def _derive_intent_signature(query_text: str, anchor_record_id: str,
                             record_type: Optional[str]) -> str:
    """Deterministic intent fingerprint for AC-1 telemetry when the caller does not
    supply an explicit intent_signature. Stable across identical retrieval intents
    so ENC-FTR-108 can cluster pathways by intent."""
    norm = "\n".join([
        (query_text or "").strip().lower(),
        (anchor_record_id or "").strip().upper(),
        (record_type or "").strip().lower(),
    ])
    return "sha256:" + hashlib.sha256(norm.encode("utf-8")).hexdigest()


def _edge_key(src: Any, rel_type: Any, dst: Any) -> str:
    """Stable, engine-independent relationship key stored in pathway telemetry."""
    return f"{src}|{rel_type}|{dst}"


def _telemetry_edge_key(src: Any, rel_type: Any, dst: Any) -> Optional[str]:
    """ENC-TSK-T85-0Z: the edge key stored beside edge_id, or None where a part is missing or holds the separator (the entry then
    carries edge_id alone, so a key never splits into the wrong three parts)."""
    parts = (src, rel_type, dst)
    if not all(isinstance(p, str) and p and "|" not in p for p in parts):
        return None
    return _edge_key(*parts)


def _reconstruct_pathway_edges(driver, project_id, anchor_record_id, result_rids):
    """AC-1 (edges_traversed + node_sequence) and AC-10 (edge_participation).

    The hybrid graph signal (GDS pageRank / warm projection) returns ranked nodes
    only — no edges. To honestly surface which graph edges participated in producing
    the result set, run one bounded shortestPath walk from the anchor to each
    resolved result node over the weighted edge topology and reconstruct the
    relationships. Bounded by _PATHWAY_EDGE_DEADLINE_S in a worker thread; returns
    empty structures on missing anchor / timeout / any error and NEVER raises into
    the request path or perturbs the already-computed RRF result.

    Returns: (edges_traversed, edge_participation, node_sequence)
    """
    if not anchor_record_id or not result_rids:
        _hybrid_telemetry_set(pathway_status="skipped")
        return [], [], ([anchor_record_id] if anchor_record_id else [])

    result_set = set(result_rids)

    # ENC-TSK-S08 (N1): in record mode the anchor is itself a member of its own
    # result set. shortestPath((a)-[*]-(a)) errors in Neo4j (start and end node
    # are the same), which made every call land in the except branch below
    # (gamma S02 baseline: pathway_status=failed on 31/31 calls). Exclude the
    # anchor from the target set, both in Python and in the Cypher.
    targets = [r for r in result_rids if r and r != anchor_record_id]
    if not targets:
        logger.info("[INFO] pathway edge reconstruction skipped: no targets besides anchor=%s",
                    anchor_record_id)
        return [], [], [anchor_record_id]

    walked: Dict[str, Any] = {}  # rows and extra key ends, kept so a late key read never costs the walked edges

    def _end_keys(_repo, rows):
        """ENC-TSK-T85-1A: an end with no record_id (a Project) is keyed by its project_id. Read by elementId, only in the
        stamped refresh form (plain Neo4j runs nothing new); the walk statement is untouched."""
        ids = [row[0] for row in rows if row[2] is None or row[3] is None]
        if not ids:
            return
        import falkordb_forms as _fforms
        import flow_weight_refresh as _fwr
        if not _fwr._stamped(driver):
            return
        try:
            walked["keys"] = {
                r["id"]: (r["src"], r["dst"])
                for r in _repo.query(_fforms.ELEMENT_ID_TO_TRIPLE_CYPHER, ids=ids)
            }
        except _graph_repo.GraphEngineBusy:
            raise      # ENC-TSK-T87-1S
        except Exception:
            logger.warning("[WARNING] pathway edge key read failed for %d edge(s)", len(ids), exc_info=True)

    def _walk():
        _repo = _graph_repo.as_repository(driver)
        if getattr(_repo, "engine_name", "neo4j") == "neo4j":
            # Pre-seam statement and edge id, byte for byte (ENC-TSK-T83-0D, DOC-3E8A49AA7305 section 4).
            cypher = (
                "MATCH (anchor {record_id: $rid, project_id: $pid}) "
                "MATCH (target) WHERE target.record_id IN $rids AND target.project_id = $pid "
                "AND target.record_id <> $rid "
                f"MATCH path = shortestPath((anchor)-[:{_PATHWAY_WALK_EDGE_UNION}*1..3]-(target)) "
                "UNWIND relationships(path) AS rel "
                "WITH DISTINCT elementId(rel) AS edge_id, type(rel) AS etype, "
                "     startNode(rel).record_id AS s, endNode(rel).record_id AS e "
                "RETURN edge_id, etype, s, e"
            )
            rows = []
            for r in _repo.query(cypher, rid=anchor_record_id, pid=project_id, rids=targets):
                rows.append((r["edge_id"], r["etype"], r["s"], r["e"]))
            walked["rows"] = rows
            _end_keys(_repo, rows)
            return rows
        # Other engines: shortestPath bound in a WITH clause; the edge id is the stable triple.
        cypher = (
            "MATCH (anchor {record_id: $rid, project_id: $pid}) "
            "MATCH (target) WHERE target.record_id IN $rids AND target.project_id = $pid "
            "AND target.record_id <> $rid "
            "WITH anchor, target, "
            f"shortestPath((anchor)-[:{_PATHWAY_WALK_EDGE_UNION}*1..3]-(target)) AS path "
            "UNWIND relationships(path) AS rel "
            "WITH DISTINCT type(rel) AS etype, "
            "     startNode(rel).record_id AS s, endNode(rel).record_id AS e, "
            "     coalesce(startNode(rel).record_id, startNode(rel).project_id) AS sk, "
            "     coalesce(endNode(rel).record_id, endNode(rel).project_id) AS ek "
            "RETURN etype, s, e, sk, ek"
        )
        rows, keys = [], {}
        for r in _repo.query(cypher, rid=anchor_record_id, pid=project_id, rids=targets):
            ends = (r.get("sk") or r["s"], r.get("ek") or r["e"])
            edge_id = _edge_key(ends[0], r["etype"], ends[1])
            rows.append((edge_id, r["etype"], r["s"], r["e"]))
            keys[edge_id] = ends
        walked["keys"] = keys
        return rows

    _pex = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:
        rows = _pex.submit(_walk).result(timeout=_PATHWAY_EDGE_DEADLINE_S)
    except concurrent.futures.TimeoutError:
        rows = walked.get("rows")
        if rows is None:
            logger.warning(
                "[WARNING] pathway edge reconstruction exceeded %.1fs for anchor=%s — "
                "emitting empty edge telemetry", _PATHWAY_EDGE_DEADLINE_S, anchor_record_id,
            )
            _hybrid_telemetry_set(pathway_status="timeout")
            return [], [], [anchor_record_id]
        logger.warning("[WARNING] pathway edge key read exceeded the walk deadline for anchor=%s", anchor_record_id)
    except _graph_repo.GraphEngineBusy:
        raise      # ENC-TSK-T87-1S: not "no pathway edges"
    except Exception:
        logger.warning("[WARNING] pathway edge reconstruction failed", exc_info=True)
        _hybrid_telemetry_set(pathway_status="failed")
        return [], [], [anchor_record_id]
    finally:
        _pex.shutdown(wait=False)
    _hybrid_telemetry_set(pathway_status="ok")

    edges_traversed: List[Dict[str, Any]] = []
    participation: Dict[str, Dict[str, Any]] = {}
    node_sequence: List[str] = [anchor_record_id]
    seen_nodes = {anchor_record_id}
    end_keys = walked.get("keys") or {}
    unkeyed = 0
    for edge_id, etype, s, e in rows:
        edges_traversed.append({"edge_id": edge_id, "type": etype, "start": s, "end": e})
        outcome = "hit" if (s in result_set or e in result_set) else "traversed"
        agg = participation.get(edge_id)
        if agg is None:
            participation[edge_id] = {
                "edge_id": edge_id,
                "traversal_count": 1,
                "retrieval_outcome": outcome,
            }
            key_src, key_dst = end_keys.get(edge_id, (s, e))
            edge_key = _telemetry_edge_key(key_src, etype, key_dst)
            if edge_key:
                participation[edge_id]["edge_key"] = edge_key
            else:
                unkeyed += 1
        else:
            agg["traversal_count"] += 1
            if outcome == "hit":
                agg["retrieval_outcome"] = "hit"
        for rid in (s, e):
            if rid and rid not in seen_nodes:
                seen_nodes.add(rid)
                node_sequence.append(rid)

    if unkeyed:
        logger.info("[INFO] pathway edges without edge_key: %d of %d", unkeyed, len(participation))
    return edges_traversed, list(participation.values()), node_sequence


def _build_pathway_telemetry_record(*, wave_id, intent_signature, project_id,
                                    anchor_record_id, node_sequence, edges_traversed,
                                    edge_participation, result_count, graph_algorithm,
                                    signal_availability, retrieval_records=None,
                                    lambda_graph=None, lambda_kw=None) -> Dict[str, Any]:
    """Assemble the AC-1 raw telemetry record (also carries the AC-10 edge
    participation list). This field set IS the ENC-FTR-108 AC-4 input contract.

    ENC-TSK-J01 (FTR-108 Ph1, design-only): edge_participation[].edge_id entries
    with retrieval_outcome == "hit" are the Ph1 source of truth for "did edge e
    participate in a successful retrieval this wave" -- the flow(e, t) signal in
    the Tero current-reinforcement contract (DOC-88A8F4835811). No flow_weight
    write path exists yet; that is Ph2, gated on an OGTM preflight not yet run.

    ENC-TSK-I98 (ENC-FTR-104 Ph1 AC-2): additive ``energy`` block carrying the
    per-record E(x) breakdown (``energy_function.build_retrieval_record``
    shape) computed for this hybrid call, plus the lambda weights used to
    compute it. ``retrieval_records``/``lambda_graph``/``lambda_kw`` all
    default to None/empty so existing callers (and the pre-I98 telemetry
    schema) are unaffected — no rename/removal of any existing field.
    """
    record = {
        "schema": "enceladus.pathway.telemetry.v1",
        "wave_id": wave_id or "unassigned",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "intent_signature": intent_signature,
        "project_id": project_id,
        "anchor_record_id": anchor_record_id or None,
        "node_sequence": node_sequence,
        "edges_traversed": edges_traversed,
        "edge_participation": edge_participation,
        "outcome": {
            "result_count": result_count,
            "graph_algorithm": graph_algorithm,
            "signal_availability": signal_availability,
        },
    }
    if retrieval_records is not None or lambda_graph is not None or lambda_kw is not None:
        record["energy"] = {
            "schema": energy_function.ENERGY_SCHEMA,
            "lambda_graph": lambda_graph,
            "lambda_kw": lambda_kw,
            "records": retrieval_records or [],
        }
    return record


def _emit_pathway_telemetry(record: Dict[str, Any]) -> None:
    """AC-1 sink. Append one JSONL telemetry object to S3 partitioned by wave_id
    when PATHWAY_TELEMETRY_BUCKET is configured; otherwise emit a structured
    CloudWatch log line (logs:PutLogEvents is already granted). Fully defensive —
    never raises into the request path."""
    try:
        line = json.dumps(record, default=str)
        if PATHWAY_TELEMETRY_BUCKET:
            try:
                wid = str(record.get("wave_id") or "unassigned").replace("/", "_") or "unassigned"
                key = (
                    f"{PATHWAY_TELEMETRY_PREFIX}/wave_id={wid}/"
                    f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{uuid.uuid4().hex}.jsonl"
                )
                _content_store().put_object(  # DVP-TSK-B20: dual mode writes the content bucket, then PATHWAY_TELEMETRY_BUCKET
                    key,
                    line.encode("utf-8"),
                    ContentType="application/x-ndjson",
                )
                return
            except Exception as exc:
                logger.warning(
                    "[WARNING] pathway telemetry S3 put failed (%s); CloudWatch fallback", exc,
                )
        logger.info("PATHWAY_TELEMETRY %s", line)
    except Exception:
        logger.exception("[ERROR] pathway telemetry emit failed (suppressed)")


def _emit_stigmergic_trace(record: Dict[str, Any]) -> None:
    """ENC-FTR-109 / ENC-TSK-K05 sink. Persist one trace to DynamoDB when configured;
    otherwise emit a structured CloudWatch line. Never raises into the request path."""
    try:
        line = json.dumps(record, default=str)
        if STIGMERGIC_TRACE_TABLE:
            try:
                import stigmergic_trace

                stigmergic_trace.emit_stigmergic_trace(
                    _get_dynamodb(), STIGMERGIC_TRACE_TABLE, record,
                )
                return
            except Exception as exc:
                logger.warning(
                    "[WARNING] stigmergic trace DDB put failed (%s); CloudWatch fallback",
                    exc,
                )
        logger.info("STIGMERGIC_TRACE %s", line)
    except Exception:
        logger.exception("[ERROR] stigmergic trace emit failed (suppressed)")


def _session_id_from_params(params: Dict[str, Any]) -> str:
    for key in ("session_id", "agent_session_id", "wave_id"):
        value = str(params.get(key) or "").strip()
        if value:
            return value
    return "unassigned"


def _maybe_emit_stigmergic_trace(
    *,
    project_id: str,
    params: Dict[str, Any],
    event_type: str,
    result: Dict[str, Any],
    outcome_signal: Dict[str, Any],
) -> None:
    """Build and emit one stigmergic trace record (telemetry-only)."""
    try:
        import stigmergic_trace

        record = stigmergic_trace.build_trace_record(
            project_id=project_id,
            session_id=_session_id_from_params(params),
            event_type=event_type,
            record_id_path=stigmergic_trace.record_id_path_from_graph_result(result),
            outcome_signal=outcome_signal,
        )
        _emit_stigmergic_trace(record)
    except Exception:
        logger.exception("[ERROR] stigmergic trace build failed (suppressed)")


_FACET_FIELDS = ("project_id", "record_type", "status", "priority")
FACETS_SOURCE_FUSED = "fused_candidates"


def _facets_from_candidates(
    nodes: Iterable[Dict[str, Any]], project_id: str = ""
) -> Dict[str, Dict[str, int]]:
    """ENC-TSK-R80-0I (DOC-52FE56D6F529 U1): query-relative facet counts.

    Counts {project_id, record_type, status, priority} over the fused candidate
    set resolved inside _query_hybrid. Pure in-process computation: no outbound
    request, no feed base. Every facet field is always present (empty dict when
    the candidate set carries no value for it) so the response shape is stable.
    """
    facets: Dict[str, Dict[str, int]] = {f: {} for f in _FACET_FIELDS}
    for node in nodes:
        if not node:
            continue
        values = {
            "project_id": node.get("project_id") or project_id,
            "record_type": node.get("record_type")
            or next(iter(str(l).lower() for l in (node.get("_labels") or [])), None),
            "status": node.get("status"),
            "priority": node.get("priority"),
        }
        for field, raw in values.items():
            if raw in (None, ""):
                continue
            key = str(raw)
            facets[field][key] = facets[field].get(key, 0) + 1
    return facets


def _query_hybrid(driver, project_id: str, params: Dict) -> Dict:
    """Phase 1 hybrid retrieval: vector + graph + keyword fused via RRF.

    Query parameters:
      query            Text query (required for vector + keyword signals).
      anchor_record_id Graph anchor node (required for graph signal).
      record_type      Optional filter (task/issue/feature/plan/lesson/document).
      top_n            Final result count (default 20, max 50).
      include_below_threshold  When "true", includes Lessons below T3.
      include_energy   When "true", each node carries energy_score +
                       energy_breakdown (FTR-104 Ph3 / ENC-TSK-J52). Default off.

    Response contract:
      {
        "nodes":             [...ordered by final score (fused RRF score +
                              ENC-TSK-I92 dispersion/corroboration bonus)...],
        "edges":             [],
        "paths":             [],
        "summary":           "Hybrid: N nodes (vector=V, graph=G, keyword=K)",
        "query_cypher":      "<hybrid-multi-query marker>",
        "signal_availability": {vector: bool, graph: bool, keyword: bool},
        "graph_algorithm":   "gds_pagerank" | "cypher_fallback" | "unavailable",
        "rrf_k":             60,
        "embedding_coverage_sample": {covered: N, total_ranked: N},
        "per_node_fusion":   {record_id: {fused_rank, per_signal_ranks, ...,
                              k_corr, b_corr, final_score, final_rank}},
        "corroboration_alpha": 0.02,
        "s_top":             <max fused_score in this call>,
        "facets":            {project_id|record_type|status|priority: {value: n}}
                             computed over the fused candidate set (always present),
        "facets_source":     "fused_candidates",
      }

    ENC-TSK-I92 (ENC-FTR-110 Ph1): each candidate's pure-RRF `fused_score`
    (vector/graph/keyword/PPR fused via `_rrf_fuse`) is augmented with a fifth,
    additive corroboration bonus B_corr — see the `corroboration` module and
    the "ENC-TSK-I92" banner below — to produce `final_score`, which is what
    `nodes`/`per_node_fusion` are actually ordered by. `fused_score`/
    `fused_rank` remain the unmodified pure-RRF values throughout.
    """
    query_text = str(params.get("query", "")).strip()
    anchor_record_id = str(params.get("anchor_record_id", "")).strip()
    record_type_filter = params.get("record_type") or None
    try:
        top_n = int(params.get("top_n", 20))
    except (TypeError, ValueError):
        top_n = 20
    top_n = max(1, min(top_n, 50))
    include_below_threshold = str(params.get("include_below_threshold", "")).lower() == "true"
    include_energy = str(params.get("include_energy", "")).lower() == "true"

    # ENC-FTR-082 Phase A (AC-1): optional pathway-telemetry provenance. Backward
    # compatible — both default to empty; intent_signature is derived deterministically
    # when absent so every hybrid call carries a stable intent fingerprint.
    wave_id = str(params.get("wave_id", "")).strip()
    intent_signature = str(params.get("intent_signature", "")).strip()
    if not intent_signature:
        intent_signature = _derive_intent_signature(query_text, anchor_record_id, record_type_filter)
    # ENC-TSK-S02: query_hash = sha256 hex of (query, anchor, record_type) — the
    # FTR-082 derivation, computed even when the caller supplied an explicit signature.
    _tel = _hybrid_telemetry_begin(
        _derive_intent_signature(query_text, anchor_record_id, record_type_filter)[len("sha256:"):]
    )

    # At least one of query or anchor_record_id is required.
    if not query_text and not anchor_record_id:
        return {"error": "hybrid search requires at least one of: query, anchor_record_id"}

    # ENC-TSK-I98 (ENC-FTR-104 Ph1 AC-2): resolve the energy-function lambda
    # weights once per call (not once per candidate) so a single hybrid call
    # never re-probes AppConfig more than once.
    _pf_t0 = time.perf_counter()
    if time.time() - _async_emit_last_enqueue > ASYNC_EMIT_FLUSH_IDLE_S:
        _flush_async_emits()  # ENC-TSK-S19: drain emits stranded by a Lambda freeze
    energy_lambda_graph, energy_lambda_kw = energy_function.load_lambda_weights()

    # ENC-TSK-I92 / ENC-TSK-Q46 (ENC-FTR-110, ENC-ISS-836): resolve the
    # call-relative corroboration alpha once per call, same one-AppConfig-probe-
    # per-call discipline as the energy lambda weights above.
    corroboration_alpha = corroboration.load_alpha()

    # ENC-TSK-F36 / ENC-ISS-268 / DOC-D4CB8048798B — verify the cached Bolt
    # pool is live before dispatching to any of the three signal functions.
    # After a Lambda container freeze that exceeded the NAT 350s idle-kill
    # window, the cached driver holds half-open sockets that will block
    # ~48s on the first write before raising ServiceUnavailable. One cheap
    # round-trip here avoids per-signal rediscovery of the dead pool and
    # ensures all three signals (vector, graph, keyword) share a live
    # driver. On failure, rebuild rebinds the module-global so subsequent
    # handler invocations also pick up the fresh pool.
    driver = _ensure_live_driver(driver)
    _tel["preflight_ms"] = _ms_since(_pf_t0)
    if driver is None:
        raise RuntimeError("graph driver unavailable after rebuild attempt")  # 503, not the caller's fault

    # ---- Signals (ENC-TSK-S09 / PLN-103 N13: run concurrently) --------------
    # Vector (embed + HNSW), graph and keyword run in ONE 3-worker executor and
    # are fused once all three return or the graph deadline lapses. Every signal
    # function opens its OWN `driver.session()` (the driver is thread-safe,
    # sessions are not), so no session is shared across the workers. Per-signal
    # *_ms is measured inside each task (S02 telemetry contract); the caller's
    # duration_ms still covers the whole call. Failure semantics are unchanged:
    # vector/keyword exceptions propagate, a graph exception or timeout degrades
    # the graph signal only (the worker is abandoned, shutdown wait=False).
    failed: set = set()  # ENC-TSK-V41-0B: signals that failed, as opposed to found nothing

    def _vector_task():
        _t = time.perf_counter()
        ranks: List[Dict[str, Any]] = []
        available = False
        if query_text:
            query_embedding, _tel["vector_source"] = _resolve_query_embedding(
                driver, project_id, query_text, anchor_record_id, params,
            )
            if query_embedding is not None:
                ranks = _hybrid_vector_ranks(
                    driver,
                    project_id,
                    query_embedding,
                    k_per_label=HYBRID_SIGNAL_TOP_N,
                    record_type_filter=record_type_filter,
                    failures=failed,
                )
                available = bool(ranks) or "vector" not in failed
            else:
                failed.add("vector")
                logger.info("[INFO] vector signal skipped — embedding computation unavailable")
        return ranks, available, _ms_since(_t)

    def _graph_task():
        # ENC-FTR-101 (Option B): try the warm standing projection first
        # (reattach + gds.pageRank.stream; no per-query projection build). On
        # miss/unconfigured/error it returns [] and we fall back to the
        # per-query path, then the Cypher proxy — all under the deadline.
        # ENC-ISS-311 / ENC-TSK-G98: the GDS path can blow past the synchronous
        # read budget, hence the hard wall-clock deadline applied by the caller.
        _t = time.perf_counter()
        # ENC-TSK-S13 (N12): in-process PPR first when the mode selects it. An
        # explicit per-request 'cypher_fallback' skips GDS too (A/B overlap checks).
        _mode = _resolve_graph_signal_mode(params)
        if _mode == "inproc_ppr":
            inproc_ranks = _hybrid_graph_ranks_inproc(
                driver, project_id, anchor_record_id, top_n=HYBRID_SIGNAL_TOP_N,
            )
            if inproc_ranks:
                return inproc_ranks, "inproc_ppr", _ms_since(_t)
        elif str((params or {}).get("graph_signal_mode") or "").strip().lower() == "cypher_fallback":
            _hop: Dict[str, Any] = {}
            forced = _hybrid_graph_ranks_cypher_fallback(
                driver, project_id, anchor_record_id, top_n=HYBRID_SIGNAL_TOP_N, hop_info=_hop, failures=failed,
            )
            _tel["hop_bound"] = _hop.get("hop_bound")
            return (forced, "cypher_fallback", _ms_since(_t)) if forced else ([], "unavailable", _ms_since(_t))
        warm_ranks = _hybrid_graph_ranks_gds_warm(
            driver, project_id, anchor_record_id, top_n=HYBRID_SIGNAL_TOP_N,
        )
        if warm_ranks:
            return warm_ranks, "gds_pagerank", _ms_since(_t)
        if _check_gds_available(driver):
            gds_ranks = _hybrid_graph_ranks_gds(
                driver, project_id, anchor_record_id, top_n=HYBRID_SIGNAL_TOP_N,
            )
            if gds_ranks:
                return gds_ranks, "gds_pagerank", _ms_since(_t)
        _hop = {}
        cypher_ranks = _hybrid_graph_ranks_cypher_fallback(
            driver, project_id, anchor_record_id, top_n=HYBRID_SIGNAL_TOP_N, hop_info=_hop, failures=failed,
        )
        _tel["hop_bound"] = _hop.get("hop_bound")
        if cypher_ranks:
            return cypher_ranks, "cypher_fallback", _ms_since(_t)
        return [], "unavailable", _ms_since(_t)

    def _keyword_task():
        # ENC-TSK-L43: OpenSearch primary, Neo4j fallback.
        _t = time.perf_counter()
        ranks: List[Dict[str, Any]] = []
        available = False
        source = "unavailable"
        if query_text:
            os_ranks, _os_facets_unused, os_err = opensearch_keyword.hybrid_keyword_ranks(
                project_id,
                query_text,
                top_n=HYBRID_SIGNAL_TOP_N,
                record_type_filter=record_type_filter,
            )
            if os_err is None:
                ranks = os_ranks
                available = bool(ranks)
                source = "opensearch"
            else:
                logger.warning(
                    "[WARNING] OpenSearch keyword arm unavailable (%s) — Neo4j fallback",
                    os_err,
                )
                ranks = _hybrid_keyword_ranks(
                    driver,
                    project_id,
                    query_text,
                    top_n=HYBRID_SIGNAL_TOP_N,
                    record_type_filter=record_type_filter,
                    timings=_tel,
                    failures=failed,
                )
                available = bool(ranks)
                source = "neo4j_fallback"
        return ranks, available, source, _ms_since(_t)

    vector_ranks: List[Dict[str, Any]] = []
    vector_available = False
    graph_ranks: List[Dict[str, Any]] = []
    graph_available = False
    graph_algorithm = "unavailable"
    keyword_ranks: List[Dict[str, Any]] = []
    keyword_available = False
    keyword_source = "unavailable"

    _sig_t0 = time.perf_counter()
    _sex = concurrent.futures.ThreadPoolExecutor(max_workers=3)
    try:
        _vfut = _sex.submit(_vector_task)
        _gfut = _sex.submit(_graph_task) if anchor_record_id else None
        _kfut = _sex.submit(_keyword_task)

        # Vector and keyword have no deadline (exceptions propagate, as before).
        vector_ranks, vector_available, _tel["vector_ms"] = _vfut.result()
        keyword_ranks, keyword_available, keyword_source, _tel["keyword_ms"] = _kfut.result()

        if _gfut is not None:
            # The deadline runs from submit, so what is left after waiting on the
            # other two signals is the graph signal's remaining budget.
            _remaining = max(0.0, _GRAPH_SIGNAL_DEADLINE_S - (time.perf_counter() - _sig_t0))
            try:
                graph_ranks, graph_algorithm, _tel["graph_ms"] = _gfut.result(timeout=_remaining)
                graph_available = bool(graph_ranks)
            except concurrent.futures.TimeoutError:
                logger.warning(
                    "[WARNING] graph signal exceeded %.1fs deadline for anchor=%s — "
                    "degrading to vector+keyword", _GRAPH_SIGNAL_DEADLINE_S, anchor_record_id,
                )
                graph_ranks, graph_available, graph_algorithm = [], False, "timeout"
                failed.add("graph")
                _tel["graph_ms"] = _ms_since(_sig_t0)
            except _graph_repo.GraphEngineBusy:
                raise      # ENC-TSK-T87-1S: a full engine queue is not "graph signal unavailable"
            except Exception:
                logger.exception("[ERROR] graph signal computation failed")
                graph_ranks, graph_available, graph_algorithm = [], False, "unavailable"
                failed.add("graph")
                _tel["graph_ms"] = _ms_since(_sig_t0)
    finally:
        _sex.shutdown(wait=False)
    _tel["graph_candidates"] = len(graph_ranks)
    _tel["graph_algorithm"] = graph_algorithm
    _tel["keyword_candidates"] = len(keyword_ranks)

    # ---- RRF fusion --------------------------------------------------------
    signals: Dict[str, List[Dict[str, Any]]] = {}
    if vector_ranks:
        signals["vector"] = vector_ranks
    if graph_ranks:
        signals["graph"] = graph_ranks
    if keyword_ranks:
        signals["keyword"] = keyword_ranks

    if not signals:
        if failed:
            raise HybridSignalsFailed(failed)
        _sig_avail = {
            "vector": vector_available,
            "graph": graph_available,
            "keyword": keyword_available,
        }
        # AC-1: emit telemetry even for zero-result retrievals (no edges/nodes).
        # ENC-TSK-I98: lambda weights are still logged even with zero candidates
        # so the AppConfig-resolved values used for this call are auditable.
        _emit_hybrid_telemetry_async(
            lambda: _build_pathway_telemetry_record(
                wave_id=wave_id, intent_signature=intent_signature, project_id=project_id,
                anchor_record_id=anchor_record_id, node_sequence=[], edges_traversed=[],
                edge_participation=[], result_count=0, graph_algorithm=graph_algorithm,
                signal_availability=_sig_avail, retrieval_records=[],
                lambda_graph=energy_lambda_graph, lambda_kw=energy_lambda_kw,
            ),
            dict(
                project_id=project_id,
                params=dict(params),
                event_type="retrieval",
                result={"pathway": {"node_sequence": []}, "nodes": []},
                outcome_signal={
                    "result_count": 0,
                    "graph_algorithm": graph_algorithm,
                    "signal_availability": _sig_avail,
                },
            ),
        )
        return {
            "nodes": [],
            "edges": [],
            "paths": [],
            "edge_participation": [],
            "pathway": {
                "node_sequence": [], "edge_count": 0,
                "intent_signature": intent_signature, "wave_id": wave_id or "unassigned",
            },
            "summary": "No signals returned candidates. "
                       "(vector=0, graph=0, keyword=0) — try a broader query or verify anchor is in the graph.",
            "query_cypher": "hybrid/no-signals",
            "signal_availability": _sig_avail,
            "graph_algorithm": graph_algorithm,
            "rrf_k": RRF_K,
            # ENC-TSK-I98 (ENC-FTR-104 Ph1): per-retrieval energy telemetry —
            # empty when no candidates were fused, but the lambda weights used
            # for this call are still surfaced for observability.
            "retrieval_records": [],
            "energy_lambda_weights": {
                "lambda_graph": energy_lambda_graph, "lambda_kw": energy_lambda_kw,
            },
            # ENC-TSK-Q46 (ENC-ISS-836): the corroboration alpha used for this
            # call and the call's top fused score (0.0 with zero candidates),
            # surfaced for observability parity with energy_lambda_weights.
            "corroboration_alpha": corroboration_alpha,
            "s_top": 0.0,
            # ENC-TSK-R80-0I: facets are always present; empty candidate set.
            "facets": _facets_from_candidates([], project_id),
            "facets_source": FACETS_SOURCE_FUSED,
            "keyword_source": keyword_source,
        }

    fused = _rrf_fuse(signals, k=RRF_K)
    # Cap to top_n + generous buffer so FSRS-6 T3 suppression doesn't starve results.
    fetch_size = min(len(fused), top_n * 3)
    top_fused = fused[:fetch_size]

    # ---- Resolve full node payloads ---------------------------------------
    top_rids = [item["record_id"] for item in top_fused]
    _nf_t0 = time.perf_counter()
    node_by_rid = _fetch_nodes_by_record_ids(driver, project_id, top_rids)
    _tel["node_fetch_ms"] = _ms_since(_nf_t0)
    _rank_t0 = time.perf_counter()  # ENC-TSK-S19: rank_cpu_ms = facets+energy+corroboration+filter
    # ENC-TSK-R80-0I (DOC-52FE56D6F529 U1): facets over the fused candidate set,
    # in-process. Replaces the OpenSearch aggregations and the prod-to-gamma
    # feed/corpus HTTP fallback (W0.5 D-2: query-relative, no prod feed base).
    _t0 = time.perf_counter()
    facets = _facets_from_candidates(
        (node_by_rid.get(rid) for rid in top_rids), project_id
    )
    _tel["facets_ms"] = _ms_since(_t0)

    # ENC-TSK-I98 (ENC-FTR-104 Ph1 AC-1/AC-2): per-candidate energy function
    # E(x) = E_vector + lambda_graph*E_PPR + lambda_kw*E_keyword, computed from
    # this call's own vector/graph/keyword signals — no new signal sources.
    # graph_score/keyword_score are normalized call-relative against the top
    # score in their respective ranked signal list (vector is already [0,1]
    # cosine similarity, so it needs no re-normalization). graph_algorithm is
    # threaded through unchanged so a unit test can assert E_PPR was sourced
    # from the FTR-101 standing AGA projection ("gds_pagerank") rather than the
    # "cypher_fallback" proxy.
    _max_graph_score = graph_ranks[0]["score"] if graph_ranks else None
    _max_keyword_score = keyword_ranks[0]["score"] if keyword_ranks else None
    energy_by_rid: Dict[str, Dict[str, Any]] = {}
    for item in top_fused:
        rid = item["record_id"]
        sig_scores = item.get("per_signal_scores") or {}
        energy_by_rid[rid] = energy_function.compute_retrieval_energy(
            vector_score=sig_scores.get("vector"),
            graph_score=sig_scores.get("graph"),
            keyword_score=sig_scores.get("keyword"),
            max_graph_score=_max_graph_score,
            max_keyword_score=_max_keyword_score,
            graph_algorithm=graph_algorithm,
            lambda_graph=energy_lambda_graph,
            lambda_kw=energy_lambda_kw,
        )

    # ENC-TSK-I92 (ENC-FTR-110 Ph1): dispersion/corroboration Weber-law bonus —
    # a fifth scoring signal, layered on top of (not folded into) the 4-signal
    # RRF sum above. For each candidate, count corroborators: other candidates
    # in this SAME result set that are similar enough to it (cosine similarity
    # >= corroboration.DEFAULT_SIMILARITY_THRESHOLD) AND pairwise dispersed
    # from each other (cosine distance >= corroboration.DISPERSION_MIN_
    # DISTANCE), so a cluster of near-duplicate records never counts as more
    # than one independent corroborator (the "dispersion constraint" —
    # corroboration.count_corroborators). B_corr is a bonus, not an RRF term:
    # it is added on top of each candidate's already-fused RRF fused_score to
    # produce final_score, and is never folded into _rrf_fuse's 1/(k+rank) sum
    # — that sum is exact-value-asserted by test_hybrid_retrieval.py and must
    # stay pure RRF. Degrades to a no-op (B_corr == 0.0 for everyone, final_
    # score == fused_score) when no candidate in this call carries a usable
    # embedding, so this is fully backward compatible with callers/tests that
    # never populate the embedding property.
    embeddings_by_rid = {
        rid: node_by_rid[rid].get(_EMBEDDING_PROPERTY)
        for rid in top_rids
        if node_by_rid.get(rid) and node_by_rid[rid].get(_EMBEDDING_PROPERTY)
    }
    corroboration_counts = corroboration.compute_corroboration_counts(embeddings_by_rid)
    # ENC-TSK-Q46 (ENC-ISS-836): call-relative bound B_corr <= alpha * S_top,
    # S_top = the call's maximum fused (pure-RRF) score.
    s_top = max((float(i["fused_score"]) for i in top_fused), default=0.0)
    corroboration_bonuses = corroboration.compute_bonuses(
        corroboration_counts, s_top=s_top, alpha=corroboration_alpha,
    )
    for item in top_fused:
        rid = item["record_id"]
        bonus = corroboration_bonuses.get(rid)
        item["k_corr"] = bonus["k_corr"] if bonus else 0
        item["b_corr"] = bonus["b_corr"] if bonus else 0.0
        item["final_score"] = item["fused_score"] + item["b_corr"]

    # Re-rank by final_score (RRF fused_score + corroboration bonus), NOT
    # fused_score alone, so a candidate several genuinely-distinct records
    # independently corroborate can outrank a single high-RRF candidate with
    # zero independent corroboration (ENC-FTR-110 AC-4 — the spurious-
    # attractor hedge this signal exists to provide). fused_rank/fused_score
    # above are left untouched (the pure-RRF values); only presentation order
    # — and the node-level final_rank/final_score below — reflect the bonus.
    # Python's sort is stable, so when every candidate's b_corr is 0.0 (no
    # embeddings / no corroboration anywhere in this call) the RRF order from
    # _rrf_fuse is preserved exactly.
    top_fused.sort(key=lambda d: d["final_score"], reverse=True)
    for idx, item in enumerate(top_fused, start=1):
        item["final_rank"] = idx

    # Ordered list of nodes matching the fused ranking.
    nodes: List[Dict[str, Any]] = []
    embedding_covered = 0
    per_node_fusion: Dict[str, Any] = {}
    for item in top_fused:
        rid = item["record_id"]
        node = node_by_rid.get(rid)
        if not node:
            # Record is in Neo4j but missing from bulk fetch (rare race); skip.
            continue
        # Annotate with fusion metadata for observability.
        node["_fused_rank"] = item["fused_rank"]
        node["_fused_score"] = item["fused_score"]
        node["_per_signal_ranks"] = item["per_signal_ranks"]
        energy_payload = energy_by_rid[rid]
        if include_energy:
            node["energy_score"] = energy_payload["retrieval_energy"]
            node["energy_breakdown"] = {
                "E_vector": energy_payload["E_vector"],
                "E_PPR": energy_payload["E_PPR"],
                "E_keyword": energy_payload["E_keyword"],
                "lambda_graph": energy_payload["lambda_graph"],
                "lambda_kw": energy_payload["lambda_kw"],
                "graph_algorithm": energy_payload["graph_algorithm"],
            }
            node["_retrieval_energy"] = energy_payload["retrieval_energy"]
        # ENC-TSK-I92 (ENC-FTR-110 Ph1): corroboration count + Weber bonus +
        # the bonus-adjusted final_score/final_rank (see banner above).
        node["_corroboration_count"] = item["k_corr"]
        node["_b_corr"] = item["b_corr"]
        node["_final_score"] = item["final_score"]
        node["_final_rank"] = item["final_rank"]
        if node.get(_EMBEDDING_PROPERTY):
            embedding_covered += 1
            # Drop the 256-float blob from the response to keep payloads small.
            node = {k: v for k, v in node.items() if k != _EMBEDDING_PROPERTY}
        per_node_fusion[rid] = {
            "fused_rank": item["fused_rank"],
            "fused_score": item["fused_score"],
            "per_signal_ranks": item["per_signal_ranks"],
            "k_corr": item["k_corr"],
            "b_corr": item["b_corr"],
            "final_score": item["final_score"],
            "final_rank": item["final_rank"],
        }
        if include_energy:
            per_node_fusion[rid]["retrieval_energy"] = energy_payload["retrieval_energy"]
            per_node_fusion[rid]["energy_breakdown"] = node.get("energy_breakdown")
        nodes.append(node)

    # ---- FSRS-6 / T3 Lesson post-filter -----------------------------------
    nodes = _apply_fsrs_t3_filter(nodes, include_below_threshold=include_below_threshold)

    # Trim to final top_n after T3 suppression.
    nodes = nodes[:top_n]

    if failed and not nodes:
        raise HybridSignalsFailed(failed)

    # ENC-FTR-082 Phase A (AC-1 edges_traversed/node_sequence, AC-10 participation):
    # reconstruct the graph edges connecting the anchor to the resolved result set.
    # Bounded + fully degradable; never perturbs `nodes`/RRF above.
    result_rids = [n.get("record_id") for n in nodes if n.get("record_id")]
    _tel["rank_cpu_ms"] = _ms_since(_rank_t0)
    _t0 = time.perf_counter()
    edges_traversed, edge_participation, node_sequence = _reconstruct_pathway_edges(
        driver, project_id, anchor_record_id, result_rids,
    )
    _tel["pathway_ms"] = _ms_since(_t0)

    summary = (
        f"Hybrid: {len(nodes)} nodes "
        f"(vector={len(vector_ranks)}, graph={len(graph_ranks)}, keyword={len(keyword_ranks)}; "
        f"graph_algo={graph_algorithm}; embedded={embedding_covered}/{len(top_fused)})"
    )
    _gds_skip = _gds_skipped_on_engine(driver)
    if _gds_skip:  # only on an engine without GDS; with Neo4j the summary is unchanged
        summary = summary[:-1] + f"; gds={_gds_skip})"

    _sig_avail = {
        "vector": vector_available,
        "graph": graph_available,
        "keyword": keyword_available,
    }

    # ENC-TSK-I98 (ENC-FTR-104 Ph1 AC-1/AC-5): the wave-close `retrieval_records`
    # shape consumed by drift_telemetry.compute_spurious_attractor_rate
    # (ENC-FTR-105 AC-7 / ENC-TSK-I91) — one entry per FINAL returned node
    # (post T3-filter/top_n trim), each carrying retrieval_energy/
    # avg_retrieval_energy plus the full component breakdown. graph_query_api
    # does not itself assemble/dispatch the wave-close event (no caller in
    # this package builds the multi-call wave aggregate and invokes
    # action="wave_close_drift" — that orchestration lives outside this
    # Lambda); this is the producer-side payload such a caller forwards
    # verbatim into retrieval_records.
    retrieval_records = [
        energy_function.build_retrieval_record(rid, energy_by_rid[rid])
        for rid in result_rids if rid in energy_by_rid
    ]

    # AC-1: emit the raw pathway-telemetry record (S3 append log when configured,
    # else CloudWatch fallback). Carries the AC-10 edge_participation list.
    # ENC-TSK-I98: additively carries the per-record energy breakdown (AC-2)
    # alongside everything FTR-082 already logs here.
    _emit_hybrid_telemetry_async(
        lambda: _build_pathway_telemetry_record(
            wave_id=wave_id, intent_signature=intent_signature, project_id=project_id,
            anchor_record_id=anchor_record_id, node_sequence=node_sequence,
            edges_traversed=edges_traversed, edge_participation=edge_participation,
            result_count=len(nodes), graph_algorithm=graph_algorithm,
            signal_availability=_sig_avail, retrieval_records=retrieval_records,
            lambda_graph=energy_lambda_graph, lambda_kw=energy_lambda_kw,
        ),
        dict(
            project_id=project_id,
            params=dict(params),
            event_type="retrieval",
            result={
                "pathway": {"node_sequence": list(node_sequence)},
                "nodes": [dict(n) for n in nodes],
                "edges": list(edges_traversed),
            },
            outcome_signal={
                "result_count": len(nodes),
                "graph_algorithm": graph_algorithm,
                "signal_availability": _sig_avail,
            },
        ),
    )

    return {
        **_degraded_marker(failed),
        "nodes": nodes,
        "edges": edges_traversed,
        "paths": [],
        "edge_participation": edge_participation,
        "pathway": {
            "node_sequence": node_sequence,
            "edge_count": len(edges_traversed),
            "intent_signature": intent_signature,
            "wave_id": wave_id or "unassigned",
        },
        "summary": summary,
        "query_cypher": "hybrid/multi-signal-rrf",
        "signal_availability": _sig_avail,
        "graph_algorithm": graph_algorithm,
        "rrf_k": RRF_K,
        "embedding_coverage_sample": {
            "covered": embedding_covered,
            "total_ranked": len(top_fused),
        },
        "per_node_fusion": per_node_fusion,
        "fsrs_t3_threshold": FSRS_T3_THRESHOLD,
        "include_below_threshold": include_below_threshold,
        # ENC-TSK-I98 (ENC-FTR-104 Ph1): per-retrieval energy telemetry, ready
        # to be forwarded as `retrieval_records` on a wave-close event.
        "retrieval_records": retrieval_records,
        "energy_lambda_weights": {
            "lambda_graph": energy_lambda_graph, "lambda_kw": energy_lambda_kw,
        },
        # ENC-TSK-Q46 (ENC-ISS-836): alpha and S_top used for this call's
        # corroboration bonus, so any client can verify B_corr <= alpha * S_top
        # (see per_node_fusion[*].b_corr/k_corr and nodes[*]._b_corr/
        # _corroboration_count/_final_score/_final_rank).
        "corroboration_alpha": corroboration_alpha,
        "s_top": s_top,
        "facets": facets,
        "facets_source": FACETS_SOURCE_FUSED,
        "keyword_source": keyword_source,
        **({"graph_gds": _gds_skip} if _gds_skip else {}),  # ENC-TSK-T85-0K: said, never silent (absent with Neo4j)
    }
# without forcing an import at module load time (deploy packages the helper at
# the top level, so the import is deferred to _compute_query_embedding).
_EMBEDDING_PROPERTY = "embedding"


def _query_adjacency(driver, project_id: str, params: Dict) -> Dict:
    """Return the project-scoped undirected simple-graph adjacency (ENC-TSK-I88).

    Read-only structural export for offline analytics — specifically the
    comp-percolation-monitor nightly Lambda (ENC-FTR-085), which needs the live
    degree sequence (Molloy-Reed) and an edge list (Monte Carlo site-percolation
    sweep). It matches every edge label without filtering, introduces NO new edge
    type, and performs no writes, so OGTM (ENC-FTR-066) is N/A — mirroring the
    vector_read exemption (graph_query_api.vector_read).

    Project ('Project') container nodes and placeholder edge-target stubs
    (is_placeholder, ENC-TSK-E06) are excluded so degree statistics reflect only
    real governed records. Each undirected pair is emitted once (a.record_id <
    b.record_id also drops self-loops), deduplicated to a simple graph across
    multiple parallel edge types. Pagination is via offset/limit over a stable
    (s, t) ordering; node_count/edge_count totals are returned on the first page
    (offset == 0) so the caller can size the corpus before streaming.

    The first page also carries ``spurious_attractor_rate`` (ENC-FTR-105 AC-7 /
    ENC-TSK-I91) — a best-effort mean over the project's most recent
    drift-telemetry records (see ``_recent_spurious_attractor_rate``), null when
    unavailable. This is a read of an existing telemetry sink, not a new edge
    type or graph write, so it does not change the OGTM analysis above.
    """
    try:
        offset = int(params.get("offset", 0) or 0)
    except (TypeError, ValueError):
        return {"error": "offset must be an integer"}
    try:
        limit = int(params.get("limit", ADJACENCY_DEFAULT_LIMIT) or ADJACENCY_DEFAULT_LIMIT)
    except (TypeError, ValueError):
        return {"error": "limit must be an integer"}
    if offset < 0:
        return {"error": "offset must be >= 0"}
    if limit < 1 or limit > ADJACENCY_MAX_LIMIT:
        return {"error": f"limit must be between 1 and {ADJACENCY_MAX_LIMIT}"}

    node_filter = (
        "n.project_id = $project_id "
        "AND NOT 'Project' IN labels(n) "
        "AND coalesce(n.is_placeholder, false) = false "
        "AND n.record_id IS NOT NULL"
    )
    edge_match = (
        "MATCH (a)-[r]-(b) "
        "WHERE a.project_id = $project_id AND b.project_id = $project_id "
        "AND NOT 'Project' IN labels(a) AND NOT 'Project' IN labels(b) "
        "AND coalesce(a.is_placeholder, false) = false "
        "AND coalesce(b.is_placeholder, false) = false "
        "AND a.record_id IS NOT NULL AND b.record_id IS NOT NULL "
        "AND a.record_id < b.record_id "
    )

    edges: List[Dict[str, str]] = []
    node_count: Optional[int] = None
    edge_count: Optional[int] = None
    # ENC-TSK-T87-0O: on the function-backed engine a page of its row limit or more raises (the engine would cut it silently),
    # so the page is one row below the limit and the reply says which size was used. Neo4j: nothing changes.
    _adj_engine = _graph_repo.function_engine_of(_graph_repo.as_repository(driver))
    limit_requested = limit
    if _adj_engine is not None:
        _adj_cap = _adj_engine.result_cap()
        if _adj_cap and limit >= _adj_cap:
            limit = _adj_cap - 1
    with _graph_repo.as_repository(driver).session() as session:
        if offset == 0:
            node_count = int(
                session.run(
                    f"MATCH (n) WHERE {node_filter} RETURN count(n) AS c",
                    project_id=project_id,
                ).single()["c"]
            )
            edge_count = int(
                session.run(
                    f"{edge_match} "
                    "RETURN count(DISTINCT [a.record_id, b.record_id]) AS c",
                    project_id=project_id,
                ).single()["c"]
            )
        page = session.run(
            f"{edge_match} "
            "WITH DISTINCT a.record_id AS s, b.record_id AS t "
            "ORDER BY s, t "
            "SKIP $offset LIMIT $limit "
            "RETURN s, t",
            project_id=project_id,
            offset=offset,
            limit=limit,
        )
        for rec in page:
            edges.append({"s": rec["s"], "t": rec["t"]})

    returned = len(edges)
    has_more = returned == limit
    result: Dict[str, Any] = {
        "nodes": [],
        "edges": edges,
        "paths": [],
        "offset": offset,
        "limit": limit,
        "returned": returned,
        "has_more": has_more,
        "next_offset": (offset + returned) if has_more else None,
        "summary": f"Adjacency page for {project_id}: {returned} edges (offset {offset}, has_more={has_more})",
        "query_cypher": "adjacency",
    }
    if limit != limit_requested:
        result["limit_requested"] = limit_requested
        result["page_clamped"] = True
    if node_count is not None:
        result["node_count"] = node_count
        result["edge_count"] = edge_count
        result["spurious_attractor_rate"] = _recent_spurious_attractor_rate(project_id)
        try:
            import flow_weight_entropy as _fwe
            if _adj_engine is not None:  # ENC-TSK-T87-0O: paged below the engine's row limit
                entropy_info = _fwe.compute_from_engine(_adj_engine, project_id)
            else:
                with _graph_repo.as_repository(driver).session() as entropy_session:
                    entropy_info = _fwe.compute_from_session(entropy_session, project_id)
            result.update(entropy_info)
        except Exception as exc:  # noqa: BLE001 — enrichment must never break adjacency reads
            logger.warning(
                "[WARNING] flow_weight_entropy enrichment failed project_id=%s",
                project_id,
                exc_info=True,
            )
            # ENC-TSK-T87-0O: the reply says why the two fields are missing, not only the log
            result["flow_weight_entropy_unavailable"] = f"{type(exc).__name__}: {str(exc)[:200]}"
    return result
# ---------------------------------------------------------------------------
# ENC-FTR-095 / ENC-TSK-I90: Sheaf Laplacian H1 inconsistency detection
# ---------------------------------------------------------------------------

def _query_sheaf_cohomology(driver, project_id: str, params: Dict) -> Dict:
    """Compute the first sheaf cohomology dimension over a tracker subgraph.

    Reads the existing governed graph (nodes + edges) via Cypher and builds a
    cellular sheaf with R^d stalks (d = embedding dim) and identity restriction
    maps on consistent edges; contradictory-status edges zero their restriction
    maps, producing first cohomology. No writes, no new edge types (OGTM-safe).

    Optional ``vertex_set_query`` restricts the computation to the connected
    subgraph around an anchor record_id; otherwise the whole project graph is
    used (bounded by MAX_RESULTS nodes).
    """
    if _sheaf_cohomology is None:
        return {"error": "sheaf_cohomology module unavailable"}

    vertex_set_query = str(params.get("vertex_set_query", "") or "").strip()

    node_projection = (
        "RETURN n.record_id AS record_id, n.status AS status, "
        "CASE WHEN n.embedding IS NULL THEN 0 ELSE size(n.embedding) END AS embedding_dim "
        "LIMIT $limit"
    )
    _on_neo4j = getattr(_graph_repo.as_repository(driver), "engine_name", "neo4j") == "neo4j"
    if not _on_neo4j:
        # ENC-TSK-T87-0F (found by the read comparison): FalkorDB refuses size() on a vecf32 value; every stored embedding has the one
        # length the pipeline enforces, so the dimension is a parameter. The Neo4j text above is untouched.
        node_projection = (
            "RETURN n.record_id AS record_id, n.status AS status, "
            "CASE WHEN n.embedding IS NULL THEN 0 ELSE $embedding_dim END AS embedding_dim "
            "LIMIT $limit"
        )
    if vertex_set_query:
        node_cypher = (
            "MATCH (start) WHERE start.project_id = $project_id "
            "AND start.record_id = $anchor "
            "OPTIONAL MATCH (start)-[*1..3]-(m) WHERE m.project_id = $project_id "
            "WITH collect(DISTINCT start) + collect(DISTINCT m) AS ns "
            "UNWIND ns AS n WITH DISTINCT n "
            "WHERE n IS NOT NULL AND NOT 'Project' IN labels(n) "
            + node_projection
        )
        node_params: Dict[str, Any] = {
            "project_id": project_id,
            "anchor": vertex_set_query.upper(),
            "limit": MAX_RESULTS + 1,        # ENC-TSK-T87-1Z: one row past the cap, to know a cut
        }
    else:
        node_cypher = (
            "MATCH (n) WHERE n.project_id = $project_id "
            "AND NOT 'Project' IN labels(n) AND n.record_id IS NOT NULL "
            + node_projection
        )
        node_params = {"project_id": project_id, "limit": MAX_RESULTS + 1}
    if not _on_neo4j:
        node_params["embedding_dim"] = _graph_repo.EMBEDDING_DIMENSIONS

    nodes: List[Dict[str, Any]] = []
    node_ids: List[str] = []
    embedding_dims: List[int] = []
    _sheaf_edges_cut = False
    with _graph_repo.as_repository(driver).session() as session:
        _sheaf_fe = _graph_repo.function_engine_of(_graph_repo.as_repository(driver))
        with (_sheaf_fe.heavy() if _sheaf_fe is not None and vertex_set_query else contextlib.nullcontext()):
            _node_rows = list(session.run(node_cypher, **node_params))     # ENC-TSK-V41-0A: the anchored walk is *1..3
        _sheaf_nodes_cut = len(_node_rows) > MAX_RESULTS
        for rec in _node_rows[:MAX_RESULTS]:
            rid = rec.get("record_id")
            if not rid:
                continue
            emb_dim = int(rec.get("embedding_dim") or 0)
            nodes.append({"record_id": rid, "status": rec.get("status") or ""})
            node_ids.append(rid)
            if emb_dim > 0:
                embedding_dims.append(emb_dim)

        edges: List[Dict[str, Any]] = []
        if node_ids:
            edge_cypher = (
                "MATCH (a)-[r]->(b) "
                "WHERE a.project_id = $project_id AND b.project_id = $project_id "
                "AND a.record_id IN $ids AND b.record_id IN $ids "
                "RETURN startNode(r).record_id AS start, endNode(r).record_id AS end, "
                "type(r) AS type LIMIT $limit"
            )
            _edge_rows = list(session.run(
                edge_cypher, project_id=project_id, ids=node_ids, limit=MAX_RESULTS * 10 + 1
            ))
            _sheaf_edges_cut = len(_edge_rows) > MAX_RESULTS * 10
            for rec in _edge_rows[:MAX_RESULTS * 10]:
                edges.append({
                    "start": rec.get("start"),
                    "end": rec.get("end"),
                    "type": rec.get("type"),
                })

    embedding_dim = max(embedding_dims) if embedding_dims else 1
    result = _sheaf_cohomology.compute_sheaf_h1(nodes, edges, embedding_dim=embedding_dim)

    _sheaf_out = {
        "nodes": [],
        "edges": [],
        "paths": [],
        "h1_dim": result["h1_dim"],
        "h1_structural": result["h1_structural"],
        "betti_1": result["betti_1"],
        "embedding_dim": result["embedding_dim"],
        "node_count": result["node_count"],
        "edge_count": result["edge_count"],
        "incidence_rank": result["incidence_rank"],
        "inconsistency_nodes": result["inconsistency_nodes"],
        "inconsistency_edges": result["inconsistency_edges"],
        "computation_ms": result["computation_ms"],
        "summary": (
            f"Sheaf H1: dim={result['h1_dim']} (structural={result['h1_structural']}, "
            f"stalk_dim={result['embedding_dim']}) over {result['node_count']} nodes / "
            f"{result['edge_count']} edges; {len(result['inconsistency_nodes'])} inconsistency node(s)"
        ),
        "query_cypher": node_cypher,
    }
    if _sheaf_nodes_cut:
        _mark_limit_cut(_sheaf_out, MAX_RESULTS, "nodes: ")
    elif _sheaf_edges_cut:
        _mark_limit_cut(_sheaf_out, MAX_RESULTS * 10, "edges: ")
    return _sheaf_out


def _query_dedup_convergence(driver, project_id: str, params: Dict) -> Dict:
    """ENC-TSK-I10 (Dedup P6): on-demand duplicate-dedup convergence snapshot
    (DOC-DF651F07D5C2 §10). Read-only; mutation-free.

    Computes the four graph-derived signals — duplicate-pair stock, the
    precision@1 recovery proxy (vs the 0.3727 baseline / ~0.8242 ceiling), new
    duplicate flow per window, and the same-type duplicate graph's LCC
    (percolation → 1) — over the live Neo4j projection. The production
    auto-merge walk-back rate is layered on by the scheduled probe
    (graph_health_metrics) from the audit-feed counters; it is not derivable
    from the graph projection (supersession provenance is not a node property),
    so this read surface returns the graph signals only.

    Query params (all optional): cosine_threshold, flow_window_days,
    vector_top_k.
    """
    def _flt(name: str, default: float) -> float:
        try:
            return float(params.get(name, default))
        except (TypeError, ValueError):
            return default

    def _intp(name: str, default: int) -> int:
        try:
            return max(1, int(params.get(name, default)))
        except (TypeError, ValueError):
            return default

    cosine_threshold = _flt("cosine_threshold", dedup_convergence.DEFAULT_COSINE_THRESHOLD)
    if not (0.0 <= cosine_threshold <= 1.0):
        return {"error": "cosine_threshold must be in [0, 1]."}
    flow_window_days = _flt("flow_window_days", float(dedup_convergence.DEFAULT_FLOW_WINDOW_DAYS))
    vector_top_k = _intp("vector_top_k", dedup_convergence.DEFAULT_VECTOR_TOP_K)

    signals = dedup_convergence.compute_graph_signals(
        driver,
        project_id,
        cosine_threshold=cosine_threshold,
        flow_window_days=flow_window_days,
        label_vector_indexes=LABEL_VECTOR_INDEXES,
        vector_top_k=vector_top_k,
    )
    # _handle_search audits node/edge/path counts; keep those keys present.
    return {"nodes": [], "edges": [], "paths": [], "convergence": signals}


SEARCH_HANDLERS = {
    "traversal": _query_traversal,
    "neighbors": _query_neighbors,
    "path": _query_path,
    "keyword": _query_keyword,
    "hybrid": _query_hybrid,
    "adjacency": _query_adjacency,
        "sheaf_cohomology": _query_sheaf_cohomology,
    "dedup_convergence": _query_dedup_convergence,
    "laplacian": _query_laplacian,
}


# ---------------------------------------------------------------------------
# Route handlers
# ---------------------------------------------------------------------------

# ENC-TSK-Q49 (BRD Phase 2, T7): hybrid fields=compact response projection.
VALID_FIELDS_MODES = {"full", "compact"}
_COMPACT_NODE_KEYS = (
    "record_id", "record_type", "title", "status", "updated_at",
    "_fused_rank", "_fused_score", "_final_rank", "_final_score",
    "_per_signal_ranks", "_corroboration_count", "_b_corr",
)
_COMPACT_DROP_KEYS = (
    "edges", "paths", "pathway", "facets", "query_cypher", "edge_participation",
)


def _project_hybrid_compact(response_body: Dict[str, Any]) -> Dict[str, Any]:
    """Project a hybrid response to the compact shape (ranking fields only).

    Pure response projection: fusion/ranking is already complete. per_node_fusion
    is limited to the returned node ids; node rows keep identity + ranking keys.
    """
    out = {k: v for k, v in response_body.items() if k not in _COMPACT_DROP_KEYS}
    nodes = [
        {k: n[k] for k in _COMPACT_NODE_KEYS if k in n}
        for n in response_body.get("nodes", [])
    ]
    out["nodes"] = nodes
    fusion = response_body.get("per_node_fusion")
    if isinstance(fusion, dict):
        keep = {n.get("record_id") for n in nodes}
        out["per_node_fusion"] = {k: v for k, v in fusion.items() if k in keep}
    return out


def _caller_attribution(event: Dict, params: Dict[str, Any]) -> Dict[str, str]:
    """ENC-TSK-R81-0F: who issued this graphsearch call (best effort, never raises).

    caller_type: 'internal' (service key), 'user' / 'agent' (JWT), 'cookie', 'unknown'.
    caller: stable id (JWT sub/username/client_id, or a service label). session_id
    comes from the request params (session_id/agent_session_id/wave_id) or the
    X-Enceladus-Session / X-Enceladus-Surface headers where present.
    """
    caller, caller_type = "unknown", "unknown"
    surface = ""
    session_id = _session_id_from_params(params)
    try:
        headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
        surface = str(headers.get("x-enceladus-surface") or params.get("surface") or "").strip()
        if session_id == "unassigned":
            session_id = str(headers.get("x-enceladus-session") or "").strip() or "unassigned"
        internal_key = headers.get("x-coordination-internal-key", "").strip()
        if internal_key and COORDINATION_INTERNAL_API_KEY and internal_key in {
            COORDINATION_INTERNAL_API_KEY, COORDINATION_INTERNAL_API_KEY_PREVIOUS,
        }:
            caller, caller_type = (surface or "internal-service"), "internal"
        else:
            claims = _egress_jwt_claims(event)
            ident = (claims.get("cognito:username") or claims.get("username")
                     or claims.get("client_id") or claims.get("sub") or "")
            if ident:
                caller = str(ident)
                caller_type = "agent" if claims.get("enc:agent_tier") else "user"
            elif _has_enceladus_id_token(event):
                caller, caller_type = "enceladus-cookie", "cookie"
    except Exception:
        logger.debug("[DEBUG] caller attribution failed (suppressed)", exc_info=True)
    return {"caller": caller, "caller_type": caller_type, "surface": surface or "unknown",
            "session_id": session_id}


def _graphsearch_audit_record(
    event: Dict, qs: Dict[str, Any], search_type: str, project_id: str,
    result: Dict[str, Any], duration_ms: int,
) -> Dict[str, Any]:
    """Build the `graphsearch_query` audit line (ENC-TSK-R81-0F AC-3).

    record_id: the anchor/target record (record_id, else anchor_record_id).
    empty_neighbors: true when a neighbors query returned nothing beyond the start
    node, so the empty-neighbors rate can be grouped by `caller` in Logs Insights.
    """
    nodes = result.get("nodes", [])
    record_id = str(qs.get("record_id") or qs.get("anchor_record_id") or "")
    audit: Dict[str, Any] = {
        "event": "graphsearch_query",
        "search_type": search_type,
        "project_id": project_id,
        "record_id": record_id,
        **_caller_attribution(event, qs),
        "depth": qs.get("depth"),
        "node_count": len(nodes),
        "edge_count": len(result.get("edges", [])),
        "path_count": len(result.get("paths", [])),
        "duration_ms": duration_ms,
        "query_cypher": result.get("query_cypher", ""),
    }
    if search_type == "hybrid":
        # ENC-TSK-S02 (PLN-103 N2): per-signal timing/candidate/pathway telemetry.
        audit.update(_hybrid_telemetry_take())
    if search_type == "neighbors":
        audit["empty_neighbors"] = len([n for n in nodes if n.get("record_id") != record_id]) == 0
    return audit


def _is_gamma_env() -> bool:
    """ENC-TSK-S22 (F6): gamma = "-gamma" function name / ENVIRONMENT_SUFFIX, else prod."""
    fn = os.environ.get("AWS_LAMBDA_FUNCTION_NAME", "")
    suffix = os.environ.get("ENVIRONMENT_SUFFIX", "")
    return fn.endswith("-gamma") or suffix == "-gamma"


def _graphsearch_emf_enabled() -> bool:
    """ENC-TSK-S22 (F6, P103-R21): GRAPHSEARCH_EMF_ENABLED env wins when set;
    otherwise the code default is true on prod, false on gamma."""
    raw = os.environ.get("GRAPHSEARCH_EMF_ENABLED")
    if raw is not None and raw.strip():
        return raw.strip().lower() not in ("0", "false", "no", "off")
    return not _is_gamma_env()


def _emit_graphsearch_emf(record: Dict[str, Any]) -> None:
    """ENC-TSK-S11 (N11, DOC-F08AE0127D4E §10): emit CloudWatch EMF for the audit record.

    Printed (not logged) so the Lambda JSON log formatter does not wrap the object and
    CloudWatch extracts Enceladus/GraphSearch metrics from the top-level `_aws` block.
    SearchDurationMs for hybrid and neighbors; HybridPathwayFailed (0/1) for hybrid.
    Never raises; kill switch GRAPHSEARCH_EMF_ENABLED (default true on prod, false on gamma).
    ENC-TSK-S22: dimensions [SearchType, Environment] keep gamma and prod series apart.
    """
    try:
        if not _graphsearch_emf_enabled():
            return
        st = record.get("search_type")
        if st not in ("hybrid", "neighbors"):
            return
        metrics = [{"Name": "SearchDurationMs", "Unit": "Milliseconds"}]
        emf: Dict[str, Any] = {"SearchType": st, "Environment": "gamma" if _is_gamma_env() else "prod", "SearchDurationMs": float(record.get("duration_ms") or 0)}
        if st == "hybrid":
            metrics.append({"Name": "HybridPathwayFailed", "Unit": "Count"})
            emf["HybridPathwayFailed"] = 1 if record.get("pathway_status") == "failed" else 0
        emf["_aws"] = {
            "Timestamp": int(time.time() * 1000),
            "CloudWatchMetrics": [{
                "Namespace": "Enceladus/GraphSearch",
                "Dimensions": [["SearchType", "Environment"]],
                "Metrics": metrics,
            }],
        }
        print(json.dumps(emf), flush=True)
    except Exception:  # noqa: BLE001 - metrics must never break a request
        pass


def _handle_search(event: Dict) -> Dict:
    """Handle GET /api/v1/tracker/graphsearch."""
    qs = event.get("queryStringParameters") or {}

    # ENC-ISS-149: Normalize edge_types from multiValueQueryStringParameters
    # (REST API v1 delivers repeated keys as a list there).
    multi_qs = event.get("multiValueQueryStringParameters") or {}
    if "edge_types" in multi_qs and isinstance(multi_qs["edge_types"], list):
        qs["edge_types"] = ",".join(multi_qs["edge_types"])

    project_id = qs.get("project_id", "")
    if not project_id:
        return _error(400, "project_id query parameter required")

    search_type = qs.get("search_type", "")
    if search_type not in VALID_SEARCH_TYPES:
        return _error(400, f"search_type must be one of: {', '.join(sorted(VALID_SEARCH_TYPES))}")

    fields_mode = (qs.get("fields") or "full").strip().lower() or "full"
    if fields_mode not in VALID_FIELDS_MODES:
        return _error(400, f"fields must be one of: {', '.join(sorted(VALID_FIELDS_MODES))}")

    depth = qs.get("depth")
    if depth is not None:
        try:
            depth_int = int(depth)
            if depth_int < 1 or depth_int > MAX_DEPTH:
                return _error(400, f"depth must be between 1 and {MAX_DEPTH}")
        except ValueError:
            return _error(400, "depth must be an integer")

    driver = _get_neo4j_driver()
    if driver is None:
        return _error(503, "Graph index temporarily unavailable. Use tracker_list for equivalent queries.",
                       code="GRAPH_UNAVAILABLE", retryable=True,
                       fallback_hint="Use search(action='tracker.list') or search(action='tracker.get') for direct DynamoDB access.")

    # ENC-TSK-S10: vector_source is an internal/agent-only override; strip it otherwise.
    if "vector_source" in qs:
        _vs = str(qs.get("vector_source") or "").strip().lower()
        if _vs in _VECTOR_SOURCES and _caller_attribution(event, qs)["caller_type"] in ("internal", "agent"):
            qs["vector_source"] = _vs
        else:
            qs.pop("vector_source", None)

    # ENC-TSK-S13: graph_signal_mode is an internal/agent-only per-request override
    # (same gate as vector_source); anyone else gets the environment default.
    if "graph_signal_mode" in qs:
        _gm = str(qs.get("graph_signal_mode") or "").strip().lower()
        if _gm in _GRAPH_SIGNAL_MODES and _caller_attribution(event, qs)["caller_type"] in ("internal", "agent"):
            qs["graph_signal_mode"] = _gm
        else:
            qs.pop("graph_signal_mode", None)

    handler_fn = SEARCH_HANDLERS[search_type]
    start = time.time()

    try:
        result = handler_fn(driver, project_id, qs)
    except (_graph_repo.GraphReplyTooLarge, *_graph_repo.refusals("GraphResultCapReached")) as exc:   # ENC-TSK-T87-1P: and the layer's ResultTruncated
        # ENC-TSK-T87-0P: the result is too large for the engine, whatever the number of tries: its own answer, never "unavailable, retry"
        logger.warning("[WARNING] Graph query result too large: search_type=%s project_id=%s cause=%s: %s", search_type, project_id,
                       type(exc).__name__, str(exc)[:200])
        too_large = isinstance(exc, _graph_repo.GraphReplyTooLarge)
        return _error(422, "The result is too large to return: " + str(exc)[:300],
                      code="RESULT_TOO_LARGE" if too_large else "RESULT_LIMIT_REACHED", retryable=False,
                      search_type=search_type, cause=type(exc).__name__,
                      hint="Narrow the search: a smaller depth, an edge_type or edge_types filter, a record_type, or a more specific query; "
                           "the same request will fail again.")
    except HybridSignalsFailed as exc:
        logger.warning("[WARNING] Hybrid search failed with nothing to show: project_id=%s failed=%s", project_id, ",".join(exc.failed))
        return _error(503, "Search could not be completed (failed signals: " + ", ".join(exc.failed) + "). Repeat the request, "
                           "or use tracker_list for equivalent queries.",
                      code="GRAPH_UNAVAILABLE", retryable=True, search_type=search_type, degraded_signals=exc.failed)
    except _graph_repo.GraphHeavyBusy as exc:
        # ENC-TSK-V41-0A: the deep-query limit, not a fault. Nothing ran.
        logger.warning("[WARNING] Heavy graph query refused: search_type=%s project_id=%s", search_type, project_id)
        return _error(503, "Too many deep graph queries are running. Repeat the request, or use a smaller depth.",
                      code="GRAPH_BUSY", retryable=True, search_type=search_type, cause=type(exc).__name__)
    except _graph_repo.GraphEngineBusy as exc:
        # ENC-TSK-T87-1S: the engine's queue of pending queries is full. Never a short 200: the request can be repeated.
        logger.warning("[WARNING] Graph engine busy: search_type=%s project_id=%s: %s", search_type, project_id, str(exc)[:200])
        return _error(503, "The graph engine is busy (its queue of pending queries is full). Repeat the request.",
                      code="GRAPH_BUSY", retryable=True, search_type=search_type, cause=type(exc).__name__)
    except _graph_repo.GraphQueryTimeLimit as exc:
        # ENC-TSK-T87-0T: the engine ended the statement at its own time limit (10 s). The graph is up and the same request ends the same way each time,
        # so it is not "unavailable, retry": a caller that obeys retry would repeat a long walk on the live graph. Neo4j path today: no time limit of
        # its own is set here (QUERY_TIMEOUT_SECONDS is defined and unused), so a query that runs too long ends at the server's transaction timeout, if
        # one is set (a driver error, answered by the generic handler below as 503 GRAPH_UNAVAILABLE), else at the Lambda or API Gateway time limit.
        logger.warning("[WARNING] Graph query hit the engine's time limit: search_type=%s project_id=%s: %s", search_type, project_id, str(exc)[:200])
        return _error(422, "The query ran into the engine's time limit: " + str(exc)[:300],
                      code="QUERY_TIME_LIMIT_REACHED", retryable=False,
                      search_type=search_type, cause=type(exc).__name__,
                      hint="Use a smaller depth or a narrower filter (an edge_type or edge_types filter, a record_type, or a more specific query); "
                           "the same request will end the same way.")
    except Exception as exc:
        if _graph_repo.is_engine_busy(exc):
            # ENC-TSK-T87-1S: a busy engine behind another class (the layer's ValueError "no vector index ..." raised from the refusal)
            logger.warning("[WARNING] Graph engine busy (behind %s): search_type=%s project_id=%s", type(exc).__name__, search_type, project_id)
            return _error(503, "The graph engine is busy (its queue of pending queries is full). Repeat the request.",
                          code="GRAPH_BUSY", retryable=True, search_type=search_type, cause="GraphEngineBusy")
        logger.exception("[ERROR] Graph query failed: search_type=%s project_id=%s", search_type, project_id)
        return _error(503, "Graph index temporarily unavailable. Use tracker_list for equivalent queries.",
                       code="GRAPH_UNAVAILABLE", retryable=True)

    duration_ms = int((time.time() - start) * 1000)

    if "error" in result:
        return _error(400, result["error"])

    # Audit log (ENC-TSK-R81-0F: carries record_id + caller attribution)
    _audit = _graphsearch_audit_record(
        event, qs, search_type, project_id, result, duration_ms,
    )
    logger.info(json.dumps(_audit))
    _emit_graphsearch_emf(_audit)  # ENC-TSK-S11 (N11)

    if search_type != "hybrid":
        _maybe_emit_stigmergic_trace(
            project_id=project_id,
            params=qs,
            event_type="traversal",
            result=result,
            outcome_signal={
                "search_type": search_type,
                "node_count": len(result.get("nodes", [])),
                "edge_count": len(result.get("edges", [])),
                "path_count": len(result.get("paths", [])),
                "duration_ms": duration_ms,
            },
        )

    response_body: Dict[str, Any] = {
        "success": True,
        "nodes": result.get("nodes", []),
        "edges": result.get("edges", []),
        "paths": result.get("paths", []),
        "summary": result.get("summary", ""),
        "query_cypher": result.get("query_cypher", ""),
        "duration_ms": duration_ms,
    }
    # ENC-TSK-B92: hybrid-specific observability fields passed through verbatim.
    # ENC-FTR-082 Phase A: edge_participation (AC-10) + pathway summary (AC-1).
    for hybrid_key in (
        "signal_availability",
        # ENC-TSK-V41-0B: present only when a signal failed.
        "degraded",
        "degraded_signals",
        "graph_algorithm",
        "rrf_k",
        "embedding_coverage_sample",
        "per_node_fusion",
        "fsrs_t3_threshold",
        "include_below_threshold",
        "edge_participation",
        "pathway",
        "facets",
        "facets_source",
        "keyword_source",
        # ENC-TSK-Q46 (ENC-ISS-836): call-relative corroboration bound inputs,
        # so any client can verify max(b_corr) <= corroboration_alpha * s_top.
        "corroboration_alpha",
        "s_top",
        # ENC-TSK-I88: adjacency export pagination + corpus-size fields.
        "node_count",
        "edge_count",
        "offset",
        "limit",
        "returned",
        "has_more",
        "next_offset",
                # ENC-FTR-095 / ENC-TSK-I90: sheaf_cohomology observability fields.
        "h1_dim",
        "h1_structural",
        "betti_1",
        "embedding_dim",
        "node_count",
        "edge_count",
        "incidence_rank",
        "inconsistency_nodes",
        "inconsistency_edges",
        "computation_ms",
        "convergence",
        # ENC-TSK-I81 / ENC-FTR-088: graph_laplacian response fields.
        "vertex_map",
        "adjacency_csr",
        "degrees",
        "eigenvalues",
        "fiedler_vector",
        "laplacian",
        # ENC-TSK-T87-1Z: a cut answer says so, for every search type that sets these (limit rides above).
        "truncated",
        "truncated_by",
    ):
        if hybrid_key in result:
            response_body[hybrid_key] = result[hybrid_key]
    if fields_mode == "compact" and search_type == "hybrid":
        response_body = _project_hybrid_compact(response_body)
    return _response(200, response_body)


# ---------------------------------------------------------------------------
# ENC-FTR-089 / ENC-TSK-I89 — raw-embedding egress (admin-scoped)
# ---------------------------------------------------------------------------

def _extract_egress_token(headers: Dict[str, str]) -> str:
    """Pull a JWT from the Authorization bearer header or the auth cookies."""
    auth_header = headers.get("authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[len("Bearer "):].strip()
    cookie = headers.get("cookie", "")
    for part in cookie.split(";"):
        part = part.strip()
        for cookie_name in ("enceladus_id_token=", "enceladus_access_token="):
            if part.startswith(cookie_name):
                return part[len(cookie_name):].strip()
    return ""


def _egress_jwt_claims(event: Dict) -> Dict[str, Any]:
    """Resolve verified JWT claims, preferring authorizer-injected context."""
    request_context = event.get("requestContext") or {}
    authorizer = request_context.get("authorizer") or {}
    jwt_context = authorizer.get("jwt") or {}
    claims = jwt_context.get("claims")
    if isinstance(claims, dict) and claims:
        return claims
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    token = _extract_egress_token(headers) or _cookie_token(event)
    if not token:
        return {}
    try:
        return _verify_cognito_token(token)  # ENC-TSK-U99: claims come from the verified token
    except ValueError:
        return {}


def _authorize_embedding_egress(event: Dict) -> Optional[str]:
    """Authorize raw-embedding egress. Returns None if allowed, else a reason.

    Accepted principals:
      - the internal service key (X-Coordination-Internal-Key), used by the MCP
        server's governed forward path;
      - Cognito tokens carrying enc:agent_tier == 'admin' OR the io-dev-admin
        group.
    Standard / elevated / observe agent tokens (and anonymous callers) are
    rejected so the caller can be answered with HTTP 403 (ENC-FTR-089 AC-2).
    """
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}

    internal_key = headers.get("x-coordination-internal-key", "")
    if internal_key and COORDINATION_INTERNAL_API_KEY:
        valid_keys = {COORDINATION_INTERNAL_API_KEY}
        if COORDINATION_INTERNAL_API_KEY_PREVIOUS:
            valid_keys.add(COORDINATION_INTERNAL_API_KEY_PREVIOUS)
        if internal_key.strip() in valid_keys:
            return None

    claims = _egress_jwt_claims(event)
    tier = str(claims.get("enc:agent_tier") or "").strip().lower()
    if tier == _EGRESS_ADMIN_AGENT_TIER:
        return None

    raw_groups = claims.get("cognito:groups") or []
    if isinstance(raw_groups, str):
        raw_groups = raw_groups.replace(",", " ").split()
    groups = {str(g).strip().lower() for g in raw_groups if str(g).strip()}
    if _EGRESS_ADMIN_COGNITO_GROUP in groups:
        return None

    return (
        "Raw-embedding egress requires the internal service key or an "
        "admin-tier (io-dev-admin) Cognito token."
    )


def _parse_egress_record_ids(event: Dict) -> List[str]:
    """Parse and de-duplicate record_ids from query params (csv or multiValue)."""
    qs = event.get("queryStringParameters") or {}
    multi_qs = event.get("multiValueQueryStringParameters") or {}

    raw_ids: List[str] = []
    if isinstance(multi_qs.get("record_ids"), list):
        for value in multi_qs["record_ids"]:
            raw_ids.extend(str(value).split(","))
    else:
        raw_ids.extend(str(qs.get("record_ids", "")).split(","))
    # Tolerate the singular form for ergonomic single-record calls.
    if not any(r.strip() for r in raw_ids) and qs.get("record_id"):
        raw_ids = str(qs.get("record_id")).split(",")

    seen: set = set()
    ordered: List[str] = []
    for candidate in raw_ids:
        record_id = candidate.strip()
        if record_id and record_id not in seen:
            seen.add(record_id)
            ordered.append(record_id)
    return ordered


# ENC-TSK-T87-2A: the statement of the embeddings_for egress as a module constant (it was built inside the handler, which needs a signed-in event), so the
# plane's read-compare block can run the reader's own text. The text is unchanged.
_EMBEDDINGS_FOR_CYPHER = (
    "MATCH (n) WHERE n.project_id = $project_id AND n.record_id IN $record_ids "
    f"RETURN n.record_id AS record_id, n.`{_EMBEDDING_PROPERTY}` AS embedding, "
    "labels(n) AS labels"
)


def _handle_embeddings_for(event: Dict) -> Dict:
    """Handle GET /api/v1/tracker/graphsearch?search_type=embeddings_for.

    ENC-FTR-089 / ENC-TSK-I89. Returns the stored Titan V2 embedding vector
    (256-dim float32, L2-normalized) for each requested record_id. Operates
    over the existing `embedding` node property written by graph_sync — no new
    edge types or graph nodes are introduced (OGTM AC-4).
    """
    auth_failure = _authorize_embedding_egress(event)
    if auth_failure is not None:
        return _error(403, auth_failure, code="PERMISSION_DENIED")

    qs = event.get("queryStringParameters") or {}
    project_id = qs.get("project_id", "")
    if not project_id:
        return _error(400, "project_id query parameter required")

    record_ids = _parse_egress_record_ids(event)
    if not record_ids:
        return _error(400, "record_ids query parameter required (comma-separated record IDs)")
    if len(record_ids) > MAX_EMBEDDING_EGRESS_RECORD_IDS:
        return _error(
            400,
            f"record_ids exceeds the maximum of {MAX_EMBEDDING_EGRESS_RECORD_IDS} per request",
        )

    driver = _ensure_live_driver(_get_neo4j_driver())
    if driver is None:
        return _error(503, "Graph index temporarily unavailable. Use tracker_list for equivalent queries.",
                      code="GRAPH_UNAVAILABLE", retryable=True)

    cypher = _EMBEDDINGS_FOR_CYPHER

    start = time.time()
    found: Dict[str, Dict[str, Any]] = {}
    try:
        with _graph_repo.as_repository(driver).session() as session:
            result = session.run(cypher, project_id=project_id, record_ids=record_ids)
            for record in result:
                rid = record["record_id"]
                if rid is None:
                    continue
                embedding = record["embedding"]
                # A record_id should resolve to one node; if a stale duplicate
                # exists, keep the first row that carries a usable vector.
                existing = found.get(rid)
                if existing is not None and existing.get("embedding") is not None:
                    continue
                found[rid] = {
                    "embedding": list(embedding) if embedding is not None else None,
                    "labels": sorted(record["labels"]) if record["labels"] else [],
                }
    except Exception:
        logger.exception("[ERROR] embeddings_for query failed: project_id=%s", project_id)
        return _error(503, "Graph index temporarily unavailable. Use tracker_list for equivalent queries.",
                      code="GRAPH_UNAVAILABLE", retryable=True)

    duration_ms = int((time.time() - start) * 1000)

    embeddings: List[Dict[str, Any]] = []
    missing: List[str] = []
    for rid in record_ids:
        entry = found.get(rid)
        vector = entry.get("embedding") if entry else None
        if isinstance(vector, list) and len(vector) == EMBEDDING_EGRESS_DIMENSIONS:
            embeddings.append({
                "record_id": rid,
                "embedding": vector,
                "dimension": len(vector),
                "labels": entry.get("labels", []),
            })
        else:
            missing.append(rid)

    # Row-aligned (N x 256) matrix of only the resolved vectors so a client can
    # call np.mean(matrix, axis=0) directly for the demand-centroid / Fréchet
    # barycenter approximation (ENC-FTR-089 AC-3).
    matrix = [item["embedding"] for item in embeddings]

    logger.info(
        json.dumps({
            "event": "embeddings_for_query",
            "project_id": project_id,
            "requested_count": len(record_ids),
            "returned_count": len(embeddings),
            "missing_count": len(missing),
            "duration_ms": duration_ms,
        })
    )

    return _response(200, {
        "success": True,
        "model_id": EMBEDDING_EGRESS_MODEL_ID,
        "dimension": EMBEDDING_EGRESS_DIMENSIONS,
        "normalize": True,
        "requested_count": len(record_ids),
        "returned_count": len(embeddings),
        "embeddings": embeddings,
        "matrix": matrix,
        "missing": missing,
        "duration_ms": duration_ms,
        # ENC-FTR-089 AC-3: response-schema documentation for centroid use.
        "response_schema": {
            "embeddings": "Array of {record_id, embedding: float[256], dimension, labels}; "
                          "row-order matches the requested record_ids minus any in `missing`.",
            "matrix": "N x 256 float matrix of the resolved vectors (embeddings[*].embedding). "
                      "Compute the demand centroid / Fréchet barycenter approximation as "
                      "np.mean(np.asarray(matrix), axis=0); valid because Titan V2 vectors are "
                      "L2-normalized so the Euclidean mean approximates the spherical barycenter.",
            "missing": "record_ids with no graph node or no stored embedding (excluded from matrix).",
        },
    })


def _graph_operating_mode(gds_plugin_present: bool, projection: Dict[str, Any]) -> Dict[str, Any]:
    """ENC-TSK-R81-0F (ENC-ISS-541): the graph signal's OPERATING mode, not plugin presence.

    Vocabulary matches hybrid's graph_algorithm: 'gds_pagerank' | 'cypher_fallback'.
    GDS_HARD_DISABLED (ENC-ISS-465/J41) forces cypher_fallback by policy even when the
    plugin is installed, so presence alone lies. 'disabled' is reported only when the
    graph signal cannot run at all (not produced here; reserved for a failed probe).
    """
    if _GDS_HARD_DISABLED:
        return {"mode": "cypher_fallback", "reason": "policy_gds_hard_disabled",
                "gds_plugin_present": bool(gds_plugin_present)}
    if gds_plugin_present:
        warm = bool(projection.get("configured")) and bool(projection.get("exists")) and not projection.get("stale")
        return {"mode": "gds_pagerank",
                "reason": "standing_projection" if warm else "per_query_projection",
                "gds_plugin_present": True}
    return {"mode": "cypher_fallback", "reason": "gds_plugin_absent", "gds_plugin_present": False}


def _graph_operating_mode_for_engine(driver, mode: Dict[str, Any]) -> Dict[str, Any]:
    """ENC-TSK-T85-0K: on an engine without GDS the health says so (a reason of its own), not 'plugin absent'. Neo4j: unchanged."""
    skip = _gds_skipped_on_engine(driver)
    if skip and mode.get("mode") == "cypher_fallback":
        return dict(mode, reason="gds_unsupported_on_engine")
    return mode


def _handle_health(event: Dict) -> Dict:
    """Handle GET /api/v1/tracker/graphsearch/health.

    ENC-ISS-312 / ENC-TSK-G99: beyond the Bolt liveness ping, run a cheap
    functional probe and report per-signal availability (vector/graph/keyword)
    so a green health can no longer mask a dead retrieval pipeline — the failure
    mode that hid the ENC-ISS-304 vector outage for weeks. Probes are wrapped
    individually so one failing signal never fails the whole health response.
    """
    driver = _get_neo4j_driver()
    if driver is None:
        return _response(200, {"status": "unavailable", "message": "Neo4j driver not initialized"})

    try:
        start = time.time()
        with _graph_repo.as_repository(driver).session() as session:
            session.run("RETURN 1 AS health").single()

        signals = {"vector": False, "graph": False, "keyword": False}
        # keyword: a known-common token must return at least one hit.
        try:
            kw = _hybrid_keyword_ranks(driver, _HEALTH_PROBE_PROJECT, _HEALTH_PROBE_TOKEN, top_n=1)
            signals["keyword"] = bool(kw)
        except Exception:
            logger.warning("[WARNING] health keyword probe failed", exc_info=True)
        # vector: the query-side embedding must be computable (module + Bedrock).
        try:
            signals["vector"] = _compute_query_embedding(_HEALTH_PROBE_TOKEN) is not None
        except Exception:
            logger.warning("[WARNING] health vector probe failed", exc_info=True)
        # graph: GDS/AGA plugin reachable (cheap CALL gds.list; no projection build).
        # ENC-TSK-R81-0F: reported below as the operating MODE, not this boolean.
        gds_plugin_present = False
        try:
            gds_plugin_present = bool(_check_gds_available(driver))
        except Exception:
            logger.warning("[WARNING] health graph probe failed", exc_info=True)

        # ENC-FTR-101 (Option B): standing-projection existence + staleness (AC-3).
        # Bounded + observable so a stale/missing warm projection is visible here
        # while the request path still degrades gracefully to the deadline path.
        graph_projection = {"configured": bool(_GDS_STANDING_PROJECTION_PREFIX)}
        try:
            graph_projection = _standing_projection_status(driver, _HEALTH_PROBE_PROJECT)
        except Exception:
            logger.warning("[WARNING] health standing-projection probe failed", exc_info=True)

        graph_mode = _graph_operating_mode_for_engine(driver, _graph_operating_mode(gds_plugin_present, graph_projection))
        # ENC-TSK-S13 (N12): when inproc_ppr is the active mode the health ping also
        # warms the projection cache (N10 pings every 5 min, TTL is 10) and the
        # operating mode reports inproc_ppr; an unloadable cache keeps the old mode.
        if _default_graph_signal_mode() == "inproc_ppr":
            try:
                _proj = inproc_ppr.get_projection(
                    driver, _HEALTH_PROBE_PROJECT, GRAPH_EDGE_WEIGHTS,
                    GRAPH_FALLBACK_DEFAULT_WEIGHT, _GDS_FLOW_WEIGHT_PROPERTY,
                )
                if _proj is not None:
                    graph_mode = {
                        "mode": "inproc_ppr", "reason": "projection_cache",
                        "gds_plugin_present": bool(gds_plugin_present),
                        "cache": inproc_ppr.cache_stats(),
                    }
            except Exception:
                logger.warning("[WARNING] health inproc_ppr warm failed", exc_info=True)
        # signals.graph is the operating mode string (truthy == the graph signal runs).
        signals["graph"] = graph_mode["mode"]

        duration_ms = int((time.time() - start) * 1000)
        return _response(200, {
            "status": "healthy",
            "response_ms": duration_ms,
            "signals": signals,
            "graph_mode": graph_mode,
            "graph_projection": graph_projection,
            "hybrid_fields_compact": True,  # ENC-TSK-Q49
        })
    except Exception as e:
        logger.warning("[WARNING] Graph health check failed: %s", e)
        return _response(200, {"status": "unavailable", "message": str(e)})


# ---------------------------------------------------------------------------
# Lambda handler
# ---------------------------------------------------------------------------

def _handle_wave_close_drift(event: Dict[str, Any]) -> Dict[str, Any]:
    """ENC-FTR-087 Phase 1 wave-close drift emission (direct-invoke action).

    Payload (event) fields:
      project_id (required), wave_id (required), prev_wave_id (optional),
      h_embeddings / v_embeddings (lists of equal-length float vectors) for
      d_centroid_L2, and one of {h_fiedler/v_fiedler} or {h_adjacency/v_adjacency}
      for d_spectral. Both metrics degrade to null when their inputs are absent
      (d_centroid may ship ahead of d_spectral per ENC-FTR-087 / ENC-FTR-088).
      retrieval_records (ENC-FTR-105 AC-7 / ENC-TSK-I91, optional) — the wave's
      retrieval records (each carrying retrieval_energy / avg_retrieval_energy)
      from which spurious_attractor_rate is computed; an explicit
      spurious_attractor_rate field, if present, takes precedence over it.

    Returns the emitted record. Never raises into the caller for a malformed
    payload — returns a structured 400 instead.
    """
    import drift_telemetry

    project_id = str(event.get("project_id", "")).strip()
    wave_id = str(event.get("wave_id", "")).strip()
    if not project_id or not wave_id:
        return _error(400, "wave_close_drift requires project_id and wave_id")
    if not DRIFT_TELEMETRY_TABLE:
        return _error(503, "DRIFT_TELEMETRY_TABLE is not configured")

    k = event.get("k", drift_telemetry.DEFAULT_SPECTRAL_K)
    try:
        record = drift_telemetry.compute_and_emit_wave_close_drift(
            ddb_client=_get_dynamodb(),
            table_name=DRIFT_TELEMETRY_TABLE,
            project_id=project_id,
            wave_id=wave_id,
            prev_wave_id=event.get("prev_wave_id"),
            h_embeddings=event.get("h_embeddings"),
            v_embeddings=event.get("v_embeddings"),
            h_adjacency=event.get("h_adjacency"),
            v_adjacency=event.get("v_adjacency"),
            h_fiedler=event.get("h_fiedler"),
            v_fiedler=event.get("v_fiedler"),
            k=int(k),
            retrieval_records=event.get("retrieval_records"),
            spurious_attractor_rate=event.get("spurious_attractor_rate"),
            re_traversal_rate=event.get("re_traversal_rate"),
        )
    except ValueError as exc:
        return _error(400, f"wave_close_drift payload error: {exc}")
    except Exception as exc:  # noqa: BLE001 — emission failures must not crash the invoke
        logger.exception("[ERROR] wave_close_drift emission failed")
        return _error(500, f"wave_close_drift emission failed: {exc}")
    return _response(200, {"emitted": record})


def _iter_wave_pathway_telemetry_records(wave_id: str) -> tuple[List[Dict[str, Any]], int, int]:
    """ENC-TSK-J90 — read back every pathway-telemetry object emitted for a wave.

    Lists ``s3://{PATHWAY_TELEMETRY_BUCKET}/{PATHWAY_TELEMETRY_PREFIX}/wave_id=<wid>/``
    (the exact partition ``_emit_pathway_telemetry`` writes to) via a paginated
    ``list_objects_v2`` and parses each object's body. Each object holds one JSON
    telemetry record per line (the emitter writes a single line today, but the
    ``.jsonl`` / ``application/x-ndjson`` contract permits multiple, so we parse
    line-by-line defensively). Blank lines and individually malformed lines are
    skipped rather than aborting the whole wave.

    Returns ``(records, objects_seen, objects_failed)`` where ``records`` is the
    flat list of every parsed telemetry record. Fully defensive: on any S3 error
    (bucket unset, list/get failure) it degrades to ``([], 0, 0)`` / partial
    results rather than raising, mirroring ``_emit_pathway_telemetry``'s
    "never crash the request path" philosophy — while still reporting the counts
    so the caller can be transparent about how much telemetry it actually saw.
    """
    records: List[Dict[str, Any]] = []
    objects_seen = 0
    objects_failed = 0
    if not PATHWAY_TELEMETRY_BUCKET:
        return records, objects_seen, objects_failed

    wid = str(wave_id or "unassigned").replace("/", "_") or "unassigned"
    prefix = f"{PATHWAY_TELEMETRY_PREFIX}/wave_id={wid}/"
    try:
        store = _content_store(_get_s3())  # DVP-TSK-B20: legacy-form keys; B31: content first, legacy on a miss
        keys: List[str] = [key for key in store.list_keys(prefix) if key]
    except Exception:
        logger.exception("[ERROR] close_wave list_objects_v2 failed (degrading to empty)")
        return records, objects_seen, objects_failed

    for key in keys:
        objects_seen += 1
        try:
            resp = store.get_object(key)
            body = resp["Body"].read()
            if isinstance(body, bytes):
                body = body.decode("utf-8")
            for line in body.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(json.loads(line))
                except (ValueError, TypeError):
                    logger.warning("[WARNING] close_wave: skipping malformed JSONL line in %s", key)
        except Exception:
            objects_failed += 1
            logger.warning("[WARNING] close_wave: failed to read telemetry object %s", key, exc_info=True)

    return records, objects_seen, objects_failed


def _handle_close_wave(event: Dict[str, Any]) -> Dict[str, Any]:
    """ENC-TSK-J90 (ENC-FTR-105 AC-7 / ENC-FTR-087) — wave-close orchestrator.

    Reads back the per-wave pathway-telemetry JSONL objects that every
    ``_query_hybrid`` call appended to S3 (``_emit_pathway_telemetry``),
    aggregates their ``energy.records[]`` arrays (the
    ``energy_function.build_retrieval_record`` shape carrying
    ``avg_retrieval_energy`` / ``retrieval_energy``) into one combined
    ``retrieval_records`` list for the wave, and drives the existing
    ``drift_telemetry.compute_and_emit_wave_close_drift`` with it — closing the
    gap where nothing fed real telemetry into ``spurious_attractor_rate``.

    Payload (event) fields:
      project_id (required), wave_id (required), prev_wave_id (optional).

    Scope: only the ``spurious_attractor_rate`` (retrieval_records) path.
    ``d_centroid_L2`` / ``d_spectral`` intentionally degrade to null here — this
    handler sources no embeddings/adjacency (per the drift_telemetry independent-
    degrade contract). OGTM: reads S3 + writes an existing DynamoDB series only;
    no new Neo4j edge type or node label is introduced.

    Empty-wave / S3-unavailable degrade cleanly: the aggregated list is empty and
    ``compute_spurious_attractor_rate`` returns its null-stub value. The response
    reports ``objects_seen`` / ``records_aggregated`` for transparency rather than
    pretending telemetry existed.
    """
    import drift_telemetry

    project_id = str(event.get("project_id", "")).strip()
    wave_id = str(event.get("wave_id", "")).strip()
    if not project_id or not wave_id:
        return _error(400, "close_wave requires project_id and wave_id")
    if not DRIFT_TELEMETRY_TABLE:
        return _error(503, "DRIFT_TELEMETRY_TABLE is not configured")

    telemetry_records, objects_seen, objects_failed = _iter_wave_pathway_telemetry_records(wave_id)

    combined_records: List[Dict[str, Any]] = []
    for rec in telemetry_records:
        if not isinstance(rec, dict):
            continue
        energy = rec.get("energy") or {}
        if not isinstance(energy, dict):
            continue
        for er in energy.get("records") or []:
            if isinstance(er, dict):
                combined_records.append(er)

    try:
        record = drift_telemetry.compute_and_emit_wave_close_drift(
            ddb_client=_get_dynamodb(),
            table_name=DRIFT_TELEMETRY_TABLE,
            project_id=project_id,
            wave_id=wave_id,
            prev_wave_id=event.get("prev_wave_id"),
            retrieval_records=combined_records,
        )
    except ValueError as exc:
        return _error(400, f"close_wave payload error: {exc}")
    except Exception as exc:  # noqa: BLE001 — emission failures must not crash the invoke
        logger.exception("[ERROR] close_wave emission failed")
        return _error(500, f"close_wave emission failed: {exc}")

    return _response(200, {
        "emitted": record,
        "wave_id": wave_id,
        "project_id": project_id,
        "objects_seen": objects_seen,
        "objects_failed": objects_failed,
        "records_aggregated": len(combined_records),
    })


def _init_clients_at_module_load() -> None:
    """ENC-TSK-R81-0D (U3): warm the Secrets Manager client, Neo4j driver and
    Bedrock runtime client during the Lambda init phase (full-CPU burst) so a
    cold invocation does not pay for them serially. Lazy-safe: every step is
    individually guarded; on any failure the per-invocation getters
    (_get_neo4j_driver, embedding.get_bedrock_runtime) re-initialise on demand,
    so a cold start can never crash at import.
    """
    try:
        _get_secretsmanager()
        _get_neo4j_driver()
    except Exception:
        logger.warning("[WARNING] module-load neo4j init failed; falling back to per-invocation init", exc_info=True)
    try:
        import embedding as _embedding

        _embedding.get_bedrock_runtime()
    except Exception:
        logger.warning("[WARNING] module-load bedrock init failed; falling back to per-invocation init", exc_info=True)


if os.environ.get("AWS_LAMBDA_FUNCTION_NAME"):
    try:
        _init_clients_at_module_load()
    except Exception:  # never fail import
        pass


def lambda_handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    """API Gateway v2 proxy handler."""
    # ENC-FTR-087 Phase 1: wave-close drift emission via direct invoke / event.
    if isinstance(event, dict) and event.get("action") == "wave_close_drift":
        return _handle_wave_close_drift(event)

    # ENC-TSK-J90 (ENC-FTR-105 AC-7): wave-close orchestrator — reads back the
    # wave's pathway-telemetry JSONL from S3, aggregates energy.records[] into a
    # combined retrieval_records list, and drives compute_and_emit_wave_close_drift
    # (feeding spurious_attractor_rate with real telemetry). Checked before the
    # generic Scheduled-Event fallback below.
    if isinstance(event, dict) and event.get("action") == "close_wave":
        return _handle_close_wave(event)

    # ENC-FTR-108 Ph2 (ENC-TSK-J02): out-of-band flow_weight refresh. Checked
    # before the generic aws.events/Scheduled-Event fallback below so an
    # explicit action='refresh_flow_weight' invoke (or EventBridge rule Input)
    # never falls through to the FTR-101 projection-refresh handler.
    if isinstance(event, dict) and event.get("action") == "refresh_flow_weight":
        return _handle_refresh_flow_weight(event)

    # ENC-TSK-M39: feed_query's OpenSearch-tier selection proxy. Checked before
    # the generic aws.events/Scheduled-Event fallback below (same reasoning as
    # refresh_flow_weight above) so an explicit action='feed_selection' invoke
    # never falls through to the FTR-101 projection-refresh handler. No Neo4j
    # driver or auth involved -- this is a direct Lambda-to-Lambda invoke, not
    # an API Gateway route.
    if isinstance(event, dict) and event.get("action") == "feed_selection":
        return _handle_feed_selection(event)

    # ENC-TSK-K43 (B66 Ph5): out-of-band Fiedler lambda-2 GraphHealth metric
    # publish. Checked before the generic aws.events/Scheduled-Event fallback
    # below (same reasoning as refresh_flow_weight above) so an explicit
    # action='publish_graph_health' invoke (or EventBridge rule Input) never
    # falls through to the FTR-101 projection-refresh handler.
    if isinstance(event, dict) and event.get("action") == "publish_graph_health":
        return _handle_publish_graph_health(event)

    # ENC-FTR-101 (Option B): out-of-band standing-projection refresh. EventBridge
    # scheduled events / direct invokes carry action='refresh_projection' (and lack
    # the API Gateway requestContext), so detect them before the HTTP routing below.
    if isinstance(event, dict) and (
        event.get("action") == "refresh_projection"
        or event.get("detail-type") == "Scheduled Event"
        or event.get("source") == "aws.events"
    ):
        return _handle_refresh_projection(event)

    method = event.get("requestContext", {}).get("http", {}).get("method", "GET")
    path = event.get("rawPath", "")

    # CORS preflight
    if method == "OPTIONS":
        return _response(204, "")

    # Health endpoint (no auth required)
    if path.endswith("/health"):
        return _handle_health(event)

    # Auth check
    auth_error = _authenticate(event)
    if auth_error:
        return _error(401, auth_error)

    # Route dispatch
    if method == "GET" and "/graphsearch" in path and not path.endswith("/health"):
        qs = event.get("queryStringParameters") or {}
        # ENC-FTR-089 / ENC-TSK-I89: admin-scoped raw-embedding egress shares the
        # graphsearch route via search_type=embeddings_for (no new API Gateway
        # route or CFN change); the handler enforces its own stricter admin gate.
        if (qs.get("search_type") or "") == EMBEDDING_EGRESS_SEARCH_TYPE:
            return _handle_embeddings_for(event)
        return _handle_search(event)

    return _error(404, f"Route not found: {method} {path}")
