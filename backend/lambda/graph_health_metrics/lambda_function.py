"""
Enceladus Graph Health Metrics Lambda — ENC-TSK-C10 / AC-13 (CloudWatch Proxy Path)
Updated ENC-TSK-K43 (B66 Ph5): FiedlerAlgebraicConnectivity now carries the
REAL Fiedler lambda2 (algebraic connectivity), not the GraphEdgeDensity proxy.

Computes graph health proxy metrics and publishes to CloudWatch. GDS is
unavailable on the current AuraDB tier (ISS-465 additionally hard-forbids any
standing GDS projection), so node/edge/orphan counts still use pure Cypher.
FiedlerAlgebraicConnectivity, however, is now sourced from the real FTR-088
graph_laplacian CSR/Fiedler path via a cross-Lambda invoke into
devops-graph-query-api's action='publish_graph_health' entrypoint (see
_fetch_real_fiedler_value) -- that entrypoint uses a BOUNDED induced subgraph
+ scipy.sparse.linalg.eigsh, which is the only tractable eigensolver at
Enceladus's ~1,500-node scale (dense Jacobi over the unbounded full graph this
Lambda already queries would be O(n^3) and infeasible in pure Python).

ENC-ISS-554: the real Fiedler path is estimator-gated (graph_query_api's
compute_fiedler_value rejects a degenerate/non-positive lambda2 -- likely a
LAPLACIAN_MAX_VERTICES sampling artifact at corpus scale -- as an explicit
failure rather than a confident zero). On any failure of that invoke
(estimator-rejected or otherwise), FiedlerAlgebraicConnectivity is simply
omitted from this interval's published batch. It no longer silently
aliases the GraphEdgeDensity value under the Fiedler metric name.

Metrics published:
  - GraphEdgeDensity (edges / nodes) in Enceladus/GraphHealth
  - IsolatedNodeRatio (zero-degree Neo4j nodes / total nodes) in Enceladus/GraphHealth
  - GraphNodeCount (total node count) in Enceladus/GraphHealth
  - FiedlerAlgebraicConnectivity (real lambda2 via graph_query_api; omitted
    this interval on any failure -- never a proxy substitute) in
    Enceladus/GraphHealth

Triggered by EventBridge on a daily schedule.

Environment variables:
  NEO4J_SECRET_NAME          Secrets Manager secret ID (default: enceladus/neo4j/auradb-credentials)
  CLOUDWATCH_NAMESPACE       CloudWatch namespace (default: Enceladus/GraphHealth)
  PROJECT_ID                 Project dimension value (default: enceladus)
  GRAPH_QUERY_API_LAMBDA_NAME  Function name for the ENC-TSK-K43 cross-Lambda
                                Fiedler lambda2 invoke (default: devops-graph-query-api)
"""

import json
import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

import boto3

import dedup_convergence

logger = logging.getLogger()
logger.setLevel(logging.INFO)

NEO4J_SECRET_NAME = os.environ.get("NEO4J_SECRET_NAME", "enceladus/neo4j/auradb-credentials")
CLOUDWATCH_NAMESPACE = os.environ.get("CLOUDWATCH_NAMESPACE", "Enceladus/GraphHealth")
PROJECT_ID = os.environ.get("PROJECT_ID", "enceladus")

# ENC-TSK-K43 (B66 Ph5): real Fiedler lambda2 via a cross-Lambda invoke into
# devops-graph-query-api's action='publish_graph_health' entrypoint (FTR-088
# graph_laplacian CSR/Fiedler path -- scipy eigsh/dense eigh over a BOUNDED
# induced subgraph, never Neo4j GDS/AGA per ISS-465). Dense Jacobi
# eigendecomposition over the FULL graph (this Lambda's existing
# MATCH (n) RETURN count(n) query has no upper bound; DOC-A3D0CDF91CE9 Q3.3
# estimates ~1,500 nodes at Enceladus scale) is O(n^3) and infeasible in pure
# Python inside a Lambda -- graph_query_api._query_laplacian's
# LAPLACIAN_MAX_VERTICES=500 cap plus scipy.sparse.linalg.eigsh is the only
# tractable path at this corpus size, so this Lambda delegates rather than
# reimplementing a second (necessarily also-bounded) eigensolver here.
GRAPH_QUERY_API_LAMBDA_NAME = os.environ.get("GRAPH_QUERY_API_LAMBDA_NAME", "devops-graph-query-api")

# --- ENC-TSK-I10 (Dedup P6) convergence-probe configuration ----------------
# Governed dedup-convergence signals (DOC-DF651F07D5C2 §10) are published to
# their own namespace so they don't dilute the C10 graph-health proxy metrics.
DEDUP_NAMESPACE = os.environ.get("DEDUP_NAMESPACE", "Enceladus/DedupConvergence")
# Namespace the production auto-merge / walk-back audit counters are emitted to
# by the dedup auto-merge producer (tracker_mutation, flag-gated DARK until the
# precision floor is certified — DOC-DF651F07D5C2 §13). Defaults to the dedup
# namespace; the probe reads them back to compute the live walk-back rate.
DEDUP_AUDIT_NAMESPACE = os.environ.get("DEDUP_AUDIT_NAMESPACE", DEDUP_NAMESPACE)
DEDUP_AUTO_MERGE_METRIC = os.environ.get("DEDUP_AUTO_MERGE_METRIC", "AutoMergeCount")
DEDUP_WALK_BACK_METRIC = os.environ.get("DEDUP_WALK_BACK_METRIC", "WalkBackCount")
# ENC-TSK-T75-0D: the only dedup-convergence signals still published as CloudWatch series (read back above).
DEDUP_SERIES_NAMES = frozenset({DEDUP_AUTO_MERGE_METRIC, DEDUP_WALK_BACK_METRIC})


def _dedup_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _dedup_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, default)))
    except (TypeError, ValueError):
        return default

_neo4j_driver = None
_creds_cache = None
_lambda_client = None
# ENC-TSK-T85-0D: the Fiedler invoke is made ONCE (no retry: a retry would run the whole computation and comparison again) and gives up after
# FIEDLER_INVOKE_READ_TIMEOUT_S, inside this function's own limit of 120 s, so a slow comparison costs the Fiedler metric of this run, never the run.
FIEDLER_INVOKE_READ_TIMEOUT_S = 75
FUNCTION_LIMIT_S = 120


def _get_lambda_client():
    global _lambda_client
    if _lambda_client is None:
        from botocore.config import Config

        _lambda_client = boto3.client("lambda", config=Config(retries={"total_max_attempts": 1},
                                                              read_timeout=FIEDLER_INVOKE_READ_TIMEOUT_S, connect_timeout=5))
    return _lambda_client


def _fetch_real_fiedler_value() -> Dict[str, Any]:
    """ENC-TSK-K43: cross-Lambda invoke into devops-graph-query-api's
    action='publish_graph_health' entrypoint to obtain the REAL Fiedler
    lambda2 (algebraic connectivity) via the bounded FTR-088 CSR/Fiedler path
    (graph_health_metric.compute_fiedler_value -> lambda_function._query_laplacian).
    That entrypoint already publishes its own Enceladus/GraphHealth datapoint
    (metric FiedlerValue) as a side effect -- this call additionally folds the
    lambda2 scalar into THIS Lambda's own metrics dict so the legacy
    FiedlerAlgebraicConnectivity metric name (ENC-TSK-C10) carries the real
    value too, preserving any existing alarms/dashboards keyed on it.

    Returns {"ok": True, "lambda2": float} on success, or {"ok": False,
    "error": str} on any invoke/parse failure -- never raises, so a
    graph_query_api outage degrades this probe rather than breaking it (same
    contract as the pre-existing dedup-convergence isolation in handler())."""
    try:
        response = _get_lambda_client().invoke(
            FunctionName=GRAPH_QUERY_API_LAMBDA_NAME,
            InvocationType="RequestResponse",
            Payload=json.dumps({"action": "publish_graph_health", "project_id": PROJECT_ID}).encode("utf-8"),
        )
        payload_raw = response.get("Payload").read()
        decoded = payload_raw.decode("utf-8") if isinstance(payload_raw, (bytes, bytearray)) else str(payload_raw)
        body = json.loads(decoded or "{}")
        if response.get("FunctionError"):
            return {"ok": False, "error": f"FunctionError: {body}"}
        results = body.get("results") or []
        for result in results:
            if result.get("ok") and result.get("project_id") == PROJECT_ID:
                # ENC-TSK-T85-0D: graph_query_api compares the value on the second engine in the same call.
                found = {"ok": True, "lambda2": float(result["lambda2"])}
                if result.get("comparison") is not None:
                    found["comparison"] = result["comparison"]
                return found
        return {"ok": False, "error": f"no successful lambda2 result for project_id={PROJECT_ID}: {body}"}
    except Exception as exc:  # pragma: no cover - defensive, mirrors dedup probe isolation
        logger.warning("[WARNING] cross-Lambda publish_graph_health invoke failed: %s", exc)
        return {"ok": False, "error": str(exc)}


def _get_neo4j_creds():
    global _creds_cache
    if _creds_cache is None:
        sm = boto3.client("secretsmanager")
        resp = sm.get_secret_value(SecretId=NEO4J_SECRET_NAME)
        _creds_cache = json.loads(resp["SecretString"])
    return _creds_cache


def _get_neo4j_driver():
    global _neo4j_driver
    if _neo4j_driver is None:
        import graph_repo
        if graph_repo.function_engine_stage():  # ENC-TSK-T87-0F: FalkorDB through the function: no neo4j package, no Neo4j secret
            _neo4j_driver = graph_repo.open_repository({})
            return _neo4j_driver
        try:
            graph_repo.require_driver()
        except ImportError:
            logger.error("[ERROR] neo4j driver not installed")
            raise
        creds = _get_neo4j_creds()
        uri = creds["NEO4J_URI"]
        user = creds.get("NEO4J_USERNAME", "neo4j")
        password = creds["NEO4J_PASSWORD"]
        _neo4j_driver = graph_repo.open_repository(
            {"NEO4J_URI": uri, "NEO4J_USERNAME": user, "NEO4J_PASSWORD": password})
    return _neo4j_driver


def _compute_metrics(driver) -> Dict[str, float]:
    """Compute graph health proxy metrics via pure Cypher (no GDS required)."""
    metrics: Dict[str, float] = {}
    global _last_fiedler_comparison
    _last_fiedler_comparison = None  # ENC-TSK-T85-0D: never carry a comparison over from an earlier run

    with driver.session() as session:
        # Total node count
        result = session.run("MATCH (n) RETURN count(n) AS total")
        node_count = result.single()["total"]
        metrics["GraphNodeCount"] = float(node_count)

        # Total relationship count
        result = session.run("MATCH ()-[r]->() RETURN count(r) AS total")
        edge_count = result.single()["total"]

        # Edge density = edges / nodes (0 if no nodes)
        if node_count > 0:
            metrics["GraphEdgeDensity"] = float(edge_count) / float(node_count)
        else:
            metrics["GraphEdgeDensity"] = 0.0

        # Isolated-node ratio = Neo4j nodes with zero incident edges / total nodes.
        # Distinct from CEE lineage_unanchored (tracker parent/plan field anchors).
        result = session.run(
            "MATCH (n) WHERE NOT (n)-[]-() RETURN count(n) AS isolated"
        )
        isolated_count = result.single()["isolated"]
        if node_count > 0:
            metrics["IsolatedNodeRatio"] = float(isolated_count) / float(node_count)
        else:
            metrics["IsolatedNodeRatio"] = 0.0

        # ENC-TSK-K43 (B66 Ph5): real Fiedler lambda2 via the FTR-088 CSR/
        # Fiedler path (cross-Lambda invoke into graph_query_api, see
        # _fetch_real_fiedler_value).
        #
        # ENC-ISS-554: this used to fall back to the GraphEdgeDensity proxy
        # (the pre-K43 ENC-TSK-C10 placeholder) under the FiedlerAlgebraicConnectivity
        # name whenever the invoke failed -- but a different metric's value
        # silently relabeled as lambda2 is exactly the "confident lie" pattern
        # this issue quarantines, not just the degenerate-zero case. On any
        # failure (invoke error, or the estimator itself reporting an
        # explicit invalid_reason for a degenerate/untrustworthy lambda2) this
        # metric is simply omitted from the published batch for this interval
        # -- silence beats a confident-but-wrong reading, matching the
        # skip-on-failure behavior graph_query_api's own FiedlerValue metric
        # already has via run_publish_graph_health.
        fiedler = _fetch_real_fiedler_value()
        _last_fiedler_comparison = fiedler.get("comparison") if fiedler.get("ok") else None
        if fiedler.get("ok"):
            metrics["FiedlerAlgebraicConnectivity"] = fiedler["lambda2"]
        else:
            logger.warning(
                "[WARNING] real Fiedler lambda2 unavailable (%s); omitting "
                "FiedlerAlgebraicConnectivity this interval rather than "
                "publishing a mislabeled proxy value",
                fiedler.get("error"),
            )

    return metrics


_last_fiedler_comparison: Optional[Dict[str, Any]] = None  # ENC-TSK-T85-0D: this run's Fiedler comparison, if any

STRUCTURAL_STATEMENTS = (
    ("nodes", "MATCH (n) RETURN count(n) AS v"),
    ("relationships", "MATCH ()-[r]->() RETURN count(r) AS v"),
    ("isolated_nodes", "MATCH (n) WHERE NOT (n)-[]-() RETURN count(n) AS v"),
)


def _structural_counts(repo) -> Dict[str, Any]:
    """ENC-TSK-T85-0D (BRD V5-FR-6): the structural statistics as exact integers, read through the
    repository so any engine answers the same statements. A statement that fails is reported as
    its error text, never as a number."""
    out: Dict[str, Any] = {}
    for name, cypher in STRUCTURAL_STATEMENTS:
        try:
            row = repo.query_one(cypher)
            out[name] = int(row["v"]) if row is not None else 0
        except Exception as exc:  # noqa: BLE001
            out[name] = f"error: {str(exc)[:200]}"
    return out


def _compare_structural(primary: Dict[str, Any], secondary: Dict[str, Any]) -> Dict[str, Any]:
    """Exact agreement per statistic; ``agree`` is True only when every statistic is an integer on both
    engines and equal."""
    diffs = {k: {"primary": primary.get(k), "secondary": secondary.get(k)}
             for k in primary
             if not (isinstance(primary.get(k), int) and isinstance(secondary.get(k), int)
                     and primary[k] == secondary[k])}
    return {"agree": not diffs, "primary": primary, "secondary": secondary, "differences": diffs}


def _two_engine_statistics(primary_repo) -> Optional[Dict[str, Any]]:
    """Both engines while both hold the graph. Off unless GRAPH_STATS_COMPARE=on and the secondary
    function is configured; never raises, never changes the published metrics."""
    if (os.environ.get("GRAPH_ENGINE") or "").strip().lower() == "falkordb":
        # This function's own engine is FalkorDB (the stage, or a reader flip): the "second engine" would be the same graph. No comparison,
        # never agreement, even with GRAPH_STATS_COMPARE=on.
        logger.info("[INFO] two-engine statistics not run: this function already reads FalkorDB (GRAPH_ENGINE=falkordb), a comparison would be FalkorDB with itself")
        return None
    stage_on = (os.environ.get("GRAPH_ENGINE") or "").strip().lower() == "dual-write"  # the template's stage
    if not stage_on and (os.environ.get("GRAPH_STATS_COMPARE") or "off").strip().lower() not in ("on", "true", "1"):
        return None
    try:
        import graph_repo
        secondary = graph_repo.function_read_repository_from_env()
        if secondary is None:
            return {"agree": False, "error": "secondary function is not configured"}
        result = _compare_structural(_structural_counts(primary_repo), _structural_counts(secondary))
        # The Fiedler value is a structural statistic too (criterion 1): computed on both engines by graph_query_api
        # in the call that fetched it, compared exactly. No comparison this run (the value is not fetched, or the
        # second engine was not asked) is NOT agreement.
        fied = _last_fiedler_comparison
        result["fiedler"] = fied if fied is not None else {"agree": False, "reason": "no Fiedler comparison this run"}
        if not result["fiedler"].get("agree"):
            result["agree"] = False
            result["differences"] = dict(result["differences"], fiedler=result["fiedler"])
        logger.info("[INFO] two-engine statistics agree=%s primary=%s secondary=%s differences=%s",
                    result["agree"], result["primary"], result["secondary"], result["differences"])
        return result
    except Exception as exc:  # noqa: BLE001
        logger.error("[ERROR] two-engine statistics failed: %s", exc, exc_info=True)
        return {"agree": False, "error": str(exc)[:300]}


def _publish_to_cloudwatch(metrics: Dict[str, float]) -> None:
    """Publish all metrics to CloudWatch."""
    cw = boto3.client("cloudwatch")
    now = datetime.now(timezone.utc)
    dimensions = [{"Name": "ProjectId", "Value": PROJECT_ID}]

    metric_data = []
    for metric_name, value in metrics.items():
        metric_data.append({
            "MetricName": metric_name,
            "Value": value,
            "Unit": "None",
            "Timestamp": now,
            "Dimensions": dimensions,
        })

    if metric_data:
        cw.put_metric_data(
            Namespace=CLOUDWATCH_NAMESPACE,
            MetricData=metric_data,
        )
        logger.info(
            "[SUCCESS] Published %d metrics to %s: %s",
            len(metric_data),
            CLOUDWATCH_NAMESPACE,
            {k: round(v, 4) for k, v in metrics.items()},
        )


def _read_walk_back_counts(window_days: float) -> Dict[str, int]:
    """ENC-TSK-I10: read the production auto-merge + walk-back audit counters
    (Sum) over the trailing window from CloudWatch.

    These counters are emitted by the dedup auto-merge producer when io enables
    MECHANICAL T-HIGH auto-walk (DOC-DF651F07D5C2 §5/§13). Until then auto-merge
    is DARK, so both sums are 0 and the walk-back rate is definitionally 0
    (shadow). A read failure degrades to 0 rather than failing the probe."""
    try:
        cw = boto3.client("cloudwatch")
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("[WARNING] walk-back counter client init failed: %s", exc)
        return {"auto_merges": 0, "walk_backs": 0}
    now = datetime.now(timezone.utc)
    start = now - timedelta(days=max(1.0, window_days))
    dimensions = [{"Name": "ProjectId", "Value": PROJECT_ID}]

    def _sum(metric_name: str) -> int:
        try:
            resp = cw.get_metric_statistics(
                Namespace=DEDUP_AUDIT_NAMESPACE,
                MetricName=metric_name,
                Dimensions=dimensions,
                StartTime=start,
                EndTime=now,
                Period=int(max(1.0, window_days) * 86400),
                Statistics=["Sum"],
            )
            return int(sum(dp.get("Sum", 0.0) for dp in resp.get("Datapoints", [])))
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("[WARNING] walk-back counter read failed (%s): %s", metric_name, exc)
            return 0

    return {
        "auto_merges": _sum(DEDUP_AUTO_MERGE_METRIC),
        "walk_backs": _sum(DEDUP_WALK_BACK_METRIC),
    }


def _compute_dedup_signals(driver) -> Dict[str, Any]:
    """ENC-TSK-I10: assemble the full dedup-convergence snapshot — the four
    graph-derived signals plus the walk-back model-health loop."""
    cosine_threshold = _dedup_float("DEDUP_COSINE_THRESHOLD", dedup_convergence.DEFAULT_COSINE_THRESHOLD)
    flow_window_days = _dedup_float("DEDUP_FLOW_WINDOW_DAYS", float(dedup_convergence.DEFAULT_FLOW_WINDOW_DAYS))
    precision_floor = _dedup_float("DEDUP_PRECISION_FLOOR", dedup_convergence.DEFAULT_PRECISION_FLOOR)
    vector_top_k = _dedup_int("DEDUP_VECTOR_TOP_K", dedup_convergence.DEFAULT_VECTOR_TOP_K)
    walkback_window_days = _dedup_float(
        "DEDUP_WALKBACK_WINDOW_DAYS", float(dedup_convergence.DEFAULT_WALKBACK_WINDOW_DAYS)
    )

    signals = dedup_convergence.compute_graph_signals(
        driver,
        PROJECT_ID,
        cosine_threshold=cosine_threshold,
        flow_window_days=flow_window_days,
        vector_top_k=vector_top_k,
    )
    counts = _read_walk_back_counts(walkback_window_days)
    signals["walk_back"] = dedup_convergence.walk_back_health(
        counts["auto_merges"], counts["walk_backs"], precision_floor
    )
    signals["walk_back"]["window_days"] = walkback_window_days
    return signals


def _publish_dedup_signals(signals: Dict[str, Any]) -> Dict[str, float]:
    """ENC-TSK-I10: publish the dedup-convergence signals as governed
    CloudWatch metrics under DEDUP_NAMESPACE."""
    wb = signals.get("walk_back", {})
    metrics: Dict[str, float] = {
        # Stock (§10): same-type duplicate-pair count, trending to floor.
        "DuplicatePairStock": float(signals.get("stock_pairs", 0)),
        # Precision@1 recovery (§10): live proxy + static baseline/ceiling refs.
        "Precision1RecoveryProxy": float(signals.get("precision_at_1_recovery_proxy", 0.0)),
        "Precision1RecoveryEstimate": float(signals.get("precision_at_1_recovery_fraction", 0.0)),
        "Precision1Baseline": float(signals.get("precision_at_1_baseline", dedup_convergence.PRECISION_AT_1_BASELINE)),
        "RecallCeiling": float(signals.get("recall_ceiling", dedup_convergence.RECALL_CEILING)),
        # Flow (§10): new same-type duplicate pairs per window.
        "NewDuplicateFlow": float(signals.get("new_duplicate_pairs", 0)),
        # Percolation (§10): LCC size → 1 at convergence + cluster count.
        "DuplicateLCCSize": float(signals.get("lcc_size", 0)),
        "NonTrivialComponentCount": float(signals.get("nontrivial_component_count", 0)),
        "EmbeddedRecordCount": float(signals.get("embedded_record_count", 0)),
        # Walk-back model-health loop (§10): live certificate-precision estimate.
        "AutoMergeWalkBackRate": float(wb.get("walk_back_rate", 0.0)),
        "AutoMergeCount": float(wb.get("auto_merge_count", 0)),
        "WalkBackCount": float(wb.get("walk_back_count", 0)),
        "WalkBackRateBreachedFloor": 1.0 if wb.get("breached_floor") else 0.0,
    }
    cw = boto3.client("cloudwatch")
    now = datetime.now(timezone.utc)
    dimensions = [{"Name": "ProjectId", "Value": PROJECT_ID}]
    # ENC-TSK-T75-0D (E-B4): only the two series this function reads back (_read_walk_back_counts) stay
    # CloudWatch metrics; the other eleven signals are fields of one structured log line.
    metric_data = [
        {"MetricName": name, "Value": value, "Unit": "None", "Timestamp": now, "Dimensions": dimensions}
        for name, value in metrics.items()
        if name in DEDUP_SERIES_NAMES
    ]
    logger.info("[DEDUP-SIGNALS] %s", json.dumps({k: round(v, 6) for k, v in sorted(metrics.items())}, sort_keys=True))
    if metric_data:
        cw.put_metric_data(Namespace=DEDUP_NAMESPACE, MetricData=metric_data)
        logger.info(
            "[SUCCESS] Published %d dedup-convergence series to %s and logged %d signals",
            len(metric_data), DEDUP_NAMESPACE, len(metrics),
        )
    return metrics


# --- ENC-TSK-N23: rhythm heavy-beat completion-stanza contract --------------
# When invoked as a rhythm tenant (backend/lambda/rhythm_cycle/tenant_invoker
# .py), the invoke payload carries ``result_key`` — the exact S3 key this
# tenant must write its completion stanza to. Scheduled EventBridge invokes
# carry no result_key and skip the write. Stanza shape mirrors
# tenant_invoker.write_completion_stanza; a write failure is logged, never
# raised — the beat's silent-tenant detection treats a missing stanza as
# silence, which is the honest signal.

RHYTHM_TENANT_NAME = "graph_health_metrics"
RHYTHM_RESULTS_BUCKET = os.environ.get("RHYTHM_RESULTS_BUCKET", "jreese-net")


def _rhythm_results_store(s3):
    """DVP-TSK-B39 (isolation W4k): the rhythm completion stanza goes through content_store.

    CONTENT_STORE_MODE=dual writes the per-environment content bucket (result_key without the legacy-only
    S3_ENV_PREFIX) AND RHYTHM_RESULTS_BUCKET (legacy), so rhythm_cycle can later read stanzas content-first. Unset or
    legacy mode is byte-identical to the raw put this replaces.
    """
    try:
        from content_store import ContentStore  # shipped to the function root by .build_extras
    except ImportError:  # local tests: the canonical shared-layer copy
        from enceladus_shared.content_store import ContentStore
    return ContentStore.from_env(s3, dict(os.environ, LEGACY_BUCKET=RHYTHM_RESULTS_BUCKET))


def _write_rhythm_stanza(event: Any, status: str, detail: Dict[str, Any] = None, output_count=None) -> bool:
    result_key = str((event or {}).get("result_key") or "").strip() if isinstance(event, dict) else ""
    if not result_key:
        return False
    body = {
        "tenant": RHYTHM_TENANT_NAME,
        "status": status,
        # ENC-TSK-N48 / BRD §4.1: assert on OUTPUT, not execution. did_work is
        # False on the skip/disable path (status != "completed"); output_count
        # exposes correct-zero (did_work=True, count=0) vs produced (count>0).
        "did_work": status == "completed",
        "output_count": output_count,
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "detail": detail or {},
    }
    try:
        _rhythm_results_store(boto3.client("s3")).put_object(  # DVP-TSK-B39: dual writes content, then RHYTHM_RESULTS_BUCKET
            result_key,
            json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8"),
            ContentType="application/json",
        )
        return True
    except Exception as exc:  # noqa: BLE001 — stanza failure must never break the run
        logger.warning("[ERROR] rhythm stanza write failed key=%s: %s", result_key, exc)
        return False


def handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    """Entry point: compute/publish graph health metrics, then honor the
    rhythm completion-stanza contract when invoked as a heavy-beat tenant
    (ENC-TSK-N23)."""
    try:
        resp = _run_metrics(event, context)
    except Exception:
        _write_rhythm_stanza(event, "failed", {})
        raise
    status = "completed" if resp.get("statusCode") == 200 else "failed"
    try:
        body = json.loads(resp.get("body") or "{}")
    except (TypeError, ValueError):
        body = {}
    # ENC-TSK-N48: output_count = number of graph-health metrics published this
    # run (len of the body "metrics" block). Does NOT touch the Fiedler lambda2
    # estimator (ENC-ISS-554's surface). None when no metrics block is present.
    metrics = body.get("metrics")
    output_count = len(metrics) if isinstance(metrics, dict) else None
    _write_rhythm_stanza(
        event,
        status,
        {"statusCode": resp.get("statusCode"), "success": body.get("success")},
        output_count=output_count,
    )
    return resp


def _run_metrics(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    """Compute and publish graph health metrics + the ENC-TSK-I10
    dedup-convergence signals (DOC-DF651F07D5C2 §10)."""
    logger.info("[START] Graph health metrics computation (proxy path)")

    try:
        driver = _get_neo4j_driver()
        metrics = _compute_metrics(driver)
        _publish_to_cloudwatch(metrics)
        two_engine = _two_engine_statistics(driver)  # ENC-TSK-T85-0D: None unless GRAPH_STATS_COMPARE=on

        # ENC-TSK-I10: dedup-convergence probe. Isolated so a dedup failure
        # (e.g. a missing vector index) never breaks the C10 graph-health path.
        dedup_result: Dict[str, Any] = {"published": False}
        try:
            signals = _compute_dedup_signals(driver)
            published = _publish_dedup_signals(signals)
            dedup_result = {
                "published": True,
                "namespace": DEDUP_NAMESPACE,
                "signals": signals,
                "published_metrics": {k: round(v, 6) for k, v in published.items()},
            }
        except Exception as exc:
            logger.error("[ERROR] Dedup-convergence probe failed: %s", exc, exc_info=True)
            dedup_result = {"published": False, "error": str(exc)}

        return {
            "statusCode": 200,
            "body": json.dumps({
                "success": True,
                "metrics": {k: round(v, 6) for k, v in metrics.items()},
                "namespace": CLOUDWATCH_NAMESPACE,
                "implementation_path": "cloudwatch_proxy",
                "gds_available": False,
                "dedup_convergence": dedup_result,
                **({"two_engine_statistics": two_engine} if two_engine is not None else {}),
            }),
        }
    except Exception as exc:
        logger.error("[ERROR] Graph health metrics failed: %s", exc, exc_info=True)
        return {
            "statusCode": 500,
            "body": json.dumps({
                "success": False,
                "error": str(exc),
            }),
        }
