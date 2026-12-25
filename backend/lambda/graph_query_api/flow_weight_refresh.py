"""ENC-FTR-108 Phase 2 (ENC-TSK-J02) -- flow_weight standing refresh job.

Implements the Tero slime-mold current-reinforcement law defined by Phase 1
(ENC-TSK-J01, DOC-88A8F4835811) as a batched, watermarked, out-of-band Neo4j
write against EXISTING relationships:

    flow_weight(t+1) = flow_weight(t) + delta*flow(e,t) - mu*flow_weight(t)

delta=0.2 (reinforcement) and mu=0.2 (decay) are the DOC-88A8F4835811 defaults
(env-overridable). The source of truth for "which edges were traversed" is
FTR-082's existing edge_participation[] telemetry -- specifically
retrieval_outcome=='hit' entries -- emitted by graph_query_api's hybrid path
(lambda_function._emit_pathway_telemetry) as one JSON object per S3 key under
s3://{PATHWAY_TELEMETRY_BUCKET}/{PATHWAY_TELEMETRY_PREFIX}/wave_id=<wid>/....
No new logging is introduced; this module only reads that existing sink.

Invocation contract (mirrors the FTR-101 _handle_refresh_projection pattern
in lambda_function.py -- same lambda, same file layout, action-dispatched):

    lambda_handler(event, context) with event like
        {"action": "refresh_flow_weight"}                      # full defaults
        {"action": "refresh_flow_weight", "bucket": "...",
         "prefix": "...", "max_objects": 5000}                 # overrides

  EventBridge wiring: point a scheduled rule's Input (or an Input Transformer
  for a wave-close event source, once one exists) at the constant JSON above.
  No CFN rule is added by this task -- see the OGTM compliance note / final
  report for why that is deliberately left as a follow-up.

Design choices (documented per the task brief, since two reasonable designs
existed for each):

  1. Watermark: a single S3 `LastModified`-epoch-ms cursor, persisted on the
     SAME meta-marker label FTR-101 already introduced (GdsProjectionMeta,
     keyed by name='flow_weight_refresh') rather than a new node label --
     this task's AC-5 hard gate forbids adding new labels/relationship
     types, and GdsProjectionMeta is already a generic "out-of-band refresher
     bookmark" marker in this codebase. Using S3 LastModified (rather than
     parsing the wave_id-partitioned key) means the scan is correct
     regardless of how telemetry keys are prefixed/partitioned.

  2. Idempotency: the ENTIRE cycle (reinforcement AND decay) is gated on the
     watermark advancing. If a run discovers zero telemetry objects newer
     than the watermark, it is a pure no-op -- no decay, no reinforcement,
     watermark unchanged. This is the literal reading of "running the same
     refresh cycle twice with no new participation data should not change
     flow_weight further": decay is a per-wave-close event, not a per-
     invocation cron tax. (The alternative -- decaying on every invocation
     regardless of new data -- would let idle edges decay faster than the
     mu=0.2 / 21-cycle contract if the job is invoked more often than waves
     actually close, so it was rejected.)

  3. Single formula, single decay pass: reinforcement and decay are the same
     equation with flow(e,t)=0 for untouched edges, so untouched edges could
     in principle be swept by the same UNWIND batch. In practice the set of
     *touched* edges (this cycle) is small and comes from telemetry, while
     the set of *all* eligible edges (for the decay-only term) is the whole
     graph -- so this module applies the full formula to touched edges via
     a chunked UNWIND batch (targeted, cheap), then applies the mu-only decay
     term to every OTHER eligible edge via one full-corpus Cypher statement
     (matches the existing _refresh_standing_projection precedent of a
     single full-corpus write, no per-edge transactions). Eligible edge
     types are GRAPH_EDGE_WEIGHTS' keys (the same weighted topology already
     used for hybrid scoring / the standing GDS projection) -- not a new
     edge-type list, and PATHWAY_TRAVERSED/TRAVERSED_BY (telemetry-only
     edges, deliberately excluded from GRAPH_EDGE_WEIGHTS per FTR-082 Phase
     A) are correctly never touched.

Relationships are matched by elementId(r) (the same identifier FTR-082 already
threads through edge_participation[].edge_id -- see
lambda_function._reconstruct_pathway_edges), so no new edge/node identity
scheme is introduced.
"""

from __future__ import annotations

import json
import logging
import os
import time
from typing import Any, Dict, List, Optional, Tuple

import graph_repo as _graph_repo  # ENC-TSK-T83-0D: repository seam

logger = logging.getLogger(__name__)
if not logger.handlers:
    logging.basicConfig(level=logging.INFO)
logger.setLevel(logging.INFO)

# ---------------------------------------------------------------------------
# Configuration (DOC-88A8F4835811 defaults; env-overridable per Ph1 contract)
# ---------------------------------------------------------------------------

try:
    FLOW_WEIGHT_DELTA = float(os.environ.get("FLOW_WEIGHT_DELTA", "0.2"))
except (TypeError, ValueError):
    FLOW_WEIGHT_DELTA = 0.2

try:
    FLOW_WEIGHT_MU = float(os.environ.get("FLOW_WEIGHT_MU", "0.2"))
except (TypeError, ValueError):
    FLOW_WEIGHT_MU = 0.2

# Neutral prior for edges that have never been written -- matches the
# flow_weight=1.0 slot FTR-101's standing projection already initializes
# (lambda_function._refresh_standing_projection), so a freshly-onboarded
# edge starts at the same "average" weight as the GDS-projection default
# rather than 0.0.
FLOW_WEIGHT_DEFAULT = 1.0

# Reuse the FTR-101 marker label (no new node label -- AC-5 hard gate).
FLOW_WEIGHT_META_LABEL = "GdsProjectionMeta"
FLOW_WEIGHT_META_NAME = "flow_weight_refresh"

# Chunk size for the touched-edge UNWIND batch write.
FLOW_WEIGHT_WRITE_CHUNK_SIZE = 500
# ENC-TSK-T85-1B, stamped form. The engine ends a statement at 10 s, and the second write of one repository session has
# GRAPH_DUAL_WRITE_WAIT_S in all (15 s on gamma). 100 labelled rows stay under 10 s even if the index were not used (79 ms a row);
# 25 unlabelled rows take about 2 s.
FLOW_WEIGHT_LABELLED_CHUNK_SIZE = 100
FLOW_WEIGHT_UNLABELLED_CHUNK_SIZE = 25

try:
    FLOW_WEIGHT_MAX_OBJECTS_PER_RUN = int(os.environ.get("FLOW_WEIGHT_MAX_OBJECTS_PER_RUN", "5000"))
except (TypeError, ValueError):
    FLOW_WEIGHT_MAX_OBJECTS_PER_RUN = 5000


# ---------------------------------------------------------------------------
# Watermark (persisted via the shared GdsProjectionMeta marker node)
# ---------------------------------------------------------------------------

def _get_watermark(driver) -> int:
    """Last-processed S3 LastModified epoch-ms, or 0 (process-everything) when
    the marker is absent. Never raises -- caller treats an error the same as
    'no watermark yet' (0), which is safe: it only risks reprocessing already-
    seen telemetry once, not corrupting flow_weight (the formula is still
    idempotent for a re-observed hit only insofar as re-application would
    double-count -- see run_refresh() for why a read error aborts the whole
    cycle instead of silently reprocessing).
    """
    try:
        with _graph_repo.as_repository(driver).session() as session:
            rec = session.run(
                f"MATCH (m:{FLOW_WEIGHT_META_LABEL} {{name: $name}}) "
                "RETURN m.last_watermark_epoch_ms AS wm",
                name=FLOW_WEIGHT_META_NAME,
            ).single()
            if rec and rec.get("wm") is not None:
                return int(rec.get("wm"))
    except Exception:
        logger.exception("[ERROR] flow_weight watermark read failed")
    return 0


def _set_watermark(driver, epoch_ms: int) -> bool:
    try:
        with _graph_repo.as_repository(driver).session() as session:
            if _is_neo4j(driver) and not _has_sink(driver):
                set_clause = ("SET m.last_watermark_epoch_ms = $epoch_ms, "
                              "m.last_refresh = datetime()")
            else:  # ENC-TSK-T85-0I: datetime() is unknown to FalkorDB, so the watermark could never advance there
                import falkordb_forms as _fforms

                set_clause = _fforms.WATERMARK_FALKORDB_SET
            _write(driver, session,
                   f"MERGE (m:{FLOW_WEIGHT_META_LABEL} {{name: $name}}) " + set_clause,
                   name=FLOW_WEIGHT_META_NAME, epoch_ms=int(epoch_ms))
        return True
    except Exception:
        logger.exception("[ERROR] flow_weight watermark write failed")
        return False


def _get_pending(driver) -> int:
    """The cycle in flight (epoch-ms of its last telemetry object), 0 when none. A read error raises: a cycle that cannot say whether
    one is in flight must not start."""
    import falkordb_forms as _fforms

    with _graph_repo.as_repository(driver).session() as session:
        rec = session.run(
            f"MATCH (m:{FLOW_WEIGHT_META_LABEL} {{name: $name}}) " + _fforms.PENDING_CYCLE_READ,
            name=FLOW_WEIGHT_META_NAME,
        ).single()
    if rec and rec.get("pending") is not None:
        return int(rec.get("pending"))
    return 0


def _set_pending(driver, pending_ms: int) -> bool:
    import falkordb_forms as _fforms

    try:
        with _graph_repo.as_repository(driver).session() as session:
            _write(driver, session,
                   f"MERGE (m:{FLOW_WEIGHT_META_LABEL} {{name: $name}}) " + _fforms.PENDING_CYCLE_SET,
                   name=FLOW_WEIGHT_META_NAME, pending_ms=int(pending_ms))
        return True
    except Exception:
        logger.exception("[ERROR] flow_weight pending-cycle write failed")
        return False


# ---------------------------------------------------------------------------
# Telemetry scan + aggregation (S3 -- FTR-082's existing sink, read-only)
# ---------------------------------------------------------------------------

def _list_new_telemetry_objects(
    s3_client,
    bucket: str,
    prefix: str,
    since_epoch_ms: int,
    max_objects: int,
    store=None,
    strict: bool = False,
) -> List[Tuple[str, int]]:
    """Return [(key, last_modified_epoch_ms), ...] for objects strictly newer
    than since_epoch_ms, oldest-first, capped at max_objects. If the cap is
    hit, callers MUST advance the watermark only to the last object actually
    processed (not "now") so the remainder is picked up on the next cycle --
    see run_refresh().

    DVP-TSK-B20 (isolation W4g): when ``store`` (a content_store.ContentStore whose
    legacy bucket is ``bucket``) is given, the listing goes through it. Keys stay
    legacy-form; with CONTENT_STORE_READ=legacy it is the same single legacy
    list_objects_v2 as the raw path.

    DVP-TSK-B45 (DVP-ISS-149): PATHWAY_TELEMETRY_PREFIX has no trailing slash and the
    role grants s3:ListBucket only under ``<prefix>/*``, so a bare-prefix list is
    AccessDenied. Both paths list ``prefix.rstrip('/') + '/'`` (an empty prefix stays empty).
    """
    out: List[Tuple[str, int]] = []
    list_prefix = prefix.rstrip("/") + "/" if prefix else prefix
    try:
        if store is not None:
            entries = store.list_objects(list_prefix)
        else:
            paginator = s3_client.get_paginator("list_objects_v2")
            entries = [
                obj
                for page in paginator.paginate(Bucket=bucket, Prefix=list_prefix)
                for obj in page.get("Contents", []) or []
            ]
        for obj in entries:
            key = obj.get("Key")
            lm = obj.get("LastModified")
            if not key or lm is None:
                continue
            lm_ms = int(lm.timestamp() * 1000)
            if lm_ms > since_epoch_ms:
                out.append((key, lm_ms))
    except Exception:
        logger.exception("[ERROR] flow_weight telemetry listing failed")
        if strict:
            raise  # ENC-TSK-T85-0K: a failed listing is not "no telemetry"; the caller must not read it as the objects being gone
        return []
    out.sort(key=lambda t: t[1])
    if len(out) > max_objects:
        logger.warning(
            "[WARNING] flow_weight refresh capped at %d/%d new telemetry objects; "
            "remainder will be picked up on the next cycle",
            max_objects, len(out),
        )
        out = out[:max_objects]
    return out


def _aggregate_hit_flow(
    s3_client,
    bucket: str,
    objects: List[Tuple[str, int]],
    store=None,
    by_key: bool = False,
) -> Dict[str, int]:
    """Sum traversal_count for retrieval_outcome=='hit' edge_participation
    entries across the given telemetry objects. Malformed/unreadable objects
    are logged and skipped -- one bad record must never abort the batch.

    ENC-TSK-T85-0Z: by_key (where relationships are matched by triple) prefers the entry's edge_key, which survives a delete and
    recreate of the relationship; an entry without one, and the plain Neo4j statement (matched by elementId), use edge_id."""
    flow: Dict[str, int] = {}
    for key, _lm_ms in objects:
        try:
            if store is not None:  # DVP-TSK-B20: legacy-form key; content first / legacy on a miss unless pinned legacy
                body = store.get_object(key)["Body"].read()
            else:
                body = s3_client.get_object(Bucket=bucket, Key=key)["Body"].read()
            record = json.loads(body)
        except Exception as exc:
            logger.warning("[WARNING] flow_weight telemetry object unreadable, skipping: %s (%s)", key, exc)
            continue
        for p in record.get("edge_participation") or []:
            if p.get("retrieval_outcome") != "hit":
                continue
            edge_id = (by_key and p.get("edge_key")) or p.get("edge_id")
            if not edge_id:
                continue
            try:
                count = int(p.get("traversal_count") or 0)
            except (TypeError, ValueError):
                count = 0
            if count <= 0:
                continue
            flow[edge_id] = flow.get(edge_id, 0) + count
    return flow


# ---------------------------------------------------------------------------
# Batched Cypher writes
# ---------------------------------------------------------------------------

def _is_neo4j(driver) -> bool:
    return getattr(_graph_repo.as_repository(driver), "engine_name", "neo4j") == "neo4j"


def _has_sink(driver) -> bool:
    """Dual-write: Neo4j is the primary and a second engine takes a replay of every committed write."""
    return getattr(_graph_repo.as_repository(driver), "_sink", None) is not None


def _stamped(driver) -> bool:
    """ENC-TSK-T85-0K: the repeat-safe, triple-matched form runs wherever a second engine is involved (a non-Neo4j engine, or Neo4j
    with the dual-write replay). Plain Neo4j keeps the pre-seam statements byte for byte."""
    return (not _is_neo4j(driver)) or _has_sink(driver)


def _write(driver, session, cypher: str, **params):
    """One write statement. With the dual-write replay it goes through execute_write, so the committed statement is replayed on the
    second engine; otherwise it is a plain run."""
    if _has_sink(driver) and hasattr(session, "execute_write"):
        return session.execute_write(lambda tx: tx.run(cypher, **params).consume())
    return session.run(cypher, **params).consume()


def _cycle_id(epoch_ms: int) -> str:
    return f"c{int(epoch_ms)}"


def _apply_reinforcement(driver, flow_by_edge: Dict[str, int], delta: float, mu: float,
                         chunk_size: int = FLOW_WEIGHT_WRITE_CHUNK_SIZE, cycle: Optional[str] = None,
                         stats: Optional[Dict[str, int]] = None) -> Optional[List[str]]:
    """Batched UNWIND write of the full reinforcement/decay formula for every
    edge_id with a positive aggregated flow this cycle. Chunked so a large
    wave never becomes one oversized transaction. Never issues a per-edge
    transaction. Returns the list of edge_ids submitted (used to exclude them
    from the decay-only pass below, regardless of whether the relationship
    still existed to be matched).

    ENC-TSK-T83-0F (DOC-3E8A49AA7305 section 4): with the engine at neo4j this is the pre-seam
    statement, byte for byte (edge ids are elementId strings). Another engine matches the
    stable triple "source|TYPE|target" that its pathway telemetry carries."""
    edge_ids = list(flow_by_edge.keys())
    if not edge_ids:
        return []
    if _stamped(driver):
        return _apply_reinforcement_stamped(driver, flow_by_edge, edge_ids, delta, mu, chunk_size, cycle or _cycle_id(0), stats)
    cypher = (
        "UNWIND $rows AS row "
        "MATCH ()-[r]-() WHERE elementId(r) = row.edge_id "
        "WITH DISTINCT r, row "
        "SET r.flow_weight = coalesce(r.flow_weight, $default) "
        "  + $delta * row.flow - $mu * coalesce(r.flow_weight, $default)"
    )
    matched = 0
    try:
        with _graph_repo.as_repository(driver).session() as session:
            for i in range(0, len(edge_ids), chunk_size):
                chunk = edge_ids[i:i + chunk_size]
                rows = [{"edge_id": eid, "flow": flow_by_edge[eid]} for eid in chunk]
                summary = session.run(
                    cypher, rows=rows, delta=delta, mu=mu, default=FLOW_WEIGHT_DEFAULT,
                ).consume()
                matched += _properties_set(summary)
    except Exception:
        logger.exception("[ERROR] flow_weight reinforcement batch write failed")
        return []
    if stats is not None:
        stats.update(matched=matched, skipped=0)
    return edge_ids


def _properties_set(summary: Any) -> int:
    try:
        return int(getattr(getattr(summary, "counters", None), "properties_set", 0) or 0)
    except (TypeError, ValueError):
        return 0


def _resolve_triples(driver, edge_ids: List[str]) -> Dict[str, List[str]]:
    """Edge id -> [src, type, dst]. A triple id ("src|TYPE|dst") is its own answer. An elementId (telemetry of a Neo4j-engine reader)
    is resolved on Neo4j when this is the dual-write primary; on another engine it cannot be and is left out (counted as unrecognised)."""
    import falkordb_forms as _fforms

    out: Dict[str, List[str]] = {}
    other: List[str] = []
    for eid in edge_ids:
        parts = str(eid).split("|")
        if len(parts) == 3 and all(parts):
            out[eid] = parts
        else:
            other.append(eid)
    if other and _is_neo4j(driver):
        try:
            with _graph_repo.as_repository(driver).session() as session:
                for i in range(0, len(other), FLOW_WEIGHT_WRITE_CHUNK_SIZE):
                    for row in session.run(_fforms.ELEMENT_ID_TO_TRIPLE_CYPHER, ids=other[i:i + FLOW_WEIGHT_WRITE_CHUNK_SIZE]):
                        if row.get("src") and row.get("rtype") and row.get("dst"):
                            out[row.get("id")] = [row.get("src"), row.get("rtype"), row.get("dst")]
        except Exception:
            logger.exception("[ERROR] flow_weight elementId resolution failed")
            raise
    return out


def _apply_reinforcement_stamped(driver, flow_by_edge, edge_ids, delta, mu, chunk_size, cycle,
                                 stats: Optional[Dict[str, int]] = None) -> Optional[List[str]]:
    """Repeat-safe reinforcement (ENC-TSK-T85-0K). Returns the submitted ids, or None when a statement failed (the cycle is then not
    finished; it is replayed whole, which the stamp makes safe)."""
    import falkordb_forms as _fforms

    try:
        resolved = _resolve_triples(driver, edge_ids)
    except Exception:
        return None
    flow_by_triple: Dict[Tuple[str, str, str], int] = {}
    for eid, (src, rtype, dst) in resolved.items():
        key = (src, rtype, dst)
        flow_by_triple[key] = flow_by_triple.get(key, 0) + flow_by_edge[eid]
    rows_all = [{"src": k[0], "rtype": k[1], "dst": k[2], "flow": v} for k, v in sorted(flow_by_triple.items())]
    # ENC-TSK-T85-1A: BELONGS_TO ends at a Project (no record_id), so those rows have their own statement.
    # ENC-TSK-T85-1B: one statement text per source label (indexed lookup); rows whose id names none go unlabelled, few at a time.
    groups: Dict[Tuple[bool, str], List[Dict[str, Any]]] = {}
    for row in rows_all:
        groups.setdefault((row["rtype"] == "BELONGS_TO", _fforms.record_label(row["src"])), []).append(row)
    belongs_to_ms = 0.0
    belongs_to_rows = 0
    statements = 0
    matched = 0
    by_label: Dict[str, int] = {}
    try:
        with _graph_repo.as_repository(driver).session() as session:
            for (belongs_to, label), rows in sorted(groups.items()):
                by_label[label or "none"] = by_label.get(label or "none", 0) + len(rows)
                build = _fforms.belongs_to_stamped_cypher if belongs_to else _fforms.reinforcement_stamped_cypher
                cypher = build(label)
                size = min(chunk_size, FLOW_WEIGHT_LABELLED_CHUNK_SIZE if label else FLOW_WEIGHT_UNLABELLED_CHUNK_SIZE)
                started = time.perf_counter()
                for i in range(0, len(rows), size):
                    summary = _write(driver, session, cypher, rows=rows[i:i + size],
                                     delta=delta, mu=mu, default=FLOW_WEIGHT_DEFAULT, cycle=cycle)
                    matched += _properties_set(summary) // 2
                    statements += 1
                if belongs_to:
                    belongs_to_rows += len(rows)
                    belongs_to_ms += (time.perf_counter() - started) * 1000.0
        logger.info("[INFO] flow_weight reinforcement (stamped, cycle=%s): triple_submitted=%d triple_matched=%d "
                    "unmatched_or_already_stamped=%d skipped_unrecognised=%d belongs_to_rows=%d belongs_to_ms=%.0f "
                    "statements=%d rows_by_label=%s",
                    cycle, len(rows_all), matched, max(0, len(rows_all) - matched),
                    len(edge_ids) - len(resolved), belongs_to_rows, belongs_to_ms, statements,
                    ",".join(f"{k}:{v}" for k, v in sorted(by_label.items())))
    except Exception:
        logger.exception("[ERROR] flow_weight reinforcement batch write failed")
        return None
    if stats is not None:
        stats.update(matched=matched, skipped=len(edge_ids) - len(resolved))
    return edge_ids


def _apply_reinforcement_triples(driver, flow_by_edge, edge_ids, delta, mu, chunk_size) -> List[str]:
    """Non-neo4j engines: match each relationship on (source id, type, target id)."""
    import falkordb_forms as _fforms  # ENC-TSK-T85-0K: the text the plane script proves on the engine

    cypher = _fforms.REINFORCEMENT_TRIPLES_CYPHER
    triples = []
    for eid in edge_ids:
        parts = str(eid).split("|")
        if len(parts) == 3 and all(parts):
            triples.append((eid, parts))
    matched = 0
    try:
        with _graph_repo.as_repository(driver).session() as session:
            for i in range(0, len(triples), chunk_size):
                rows = [{"src": p[0], "rtype": p[1], "dst": p[2], "flow": flow_by_edge[eid]}
                        for eid, p in triples[i:i + chunk_size]]
                summary = session.run(cypher, rows=rows, delta=delta, mu=mu,
                                      default=FLOW_WEIGHT_DEFAULT).consume()
                try:
                    matched += int(getattr(getattr(summary, "counters", None), "properties_set", 0) or 0)
                except (TypeError, ValueError):
                    pass
        logger.info("[INFO] flow_weight reinforcement: triple_submitted=%d triple_matched=%d "
                    "unmatched=%d skipped_unrecognised=%d",
                    len(triples), matched, max(0, len(triples) - matched), len(edge_ids) - len(triples))
    except Exception:
        logger.exception("[ERROR] flow_weight reinforcement batch write failed")
        return []
    return edge_ids


def _apply_decay_stamped(driver, mu: float, edge_types: List[str], cycle: str) -> bool:
    """Repeat-safe decay, one statement per edge type (each bounded by the type's edges; a failed type is logged and the cycle is not
    finished, a replay skips what is stamped)."""
    import falkordb_forms as _fforms

    ok = True
    for edge_type in edge_types:
        try:
            with _graph_repo.as_repository(driver).session() as session:
                _write(driver, session, _fforms.decay_stamped_cypher(edge_type), mu=mu, default=FLOW_WEIGHT_DEFAULT, cycle=cycle)
        except Exception:
            logger.exception("[ERROR] flow_weight decay failed for edge type %s", edge_type)
            ok = False
    return ok


def _apply_decay(driver, touched_edge_ids: List[str], mu: float, edge_types: List[str],
                 cycle: Optional[str] = None) -> Optional[bool]:
    """Single full-corpus decay-only pass (mu term) over every eligible edge
    NOT touched this cycle. One Cypher statement, not a per-edge loop --
    matches the _refresh_standing_projection precedent. edge_types is the
    GRAPH_EDGE_WEIGHTS key set (the existing weighted topology); telemetry-
    only edges (PATHWAY_TRAVERSED/TRAVERSED_BY) are never in that set, so
    they are correctly never written here. With the engine at neo4j the statement is the
    pre-seam one, byte for byte (ENC-TSK-T83-0F)."""
    if not edge_types:
        return None
    if _stamped(driver):
        return _apply_decay_stamped(driver, mu, edge_types, cycle or _cycle_id(0))
    edge_union = "|".join(edge_types)
    if _is_neo4j(driver):
        cypher = (
            f"MATCH ()-[r:{edge_union}]-() "
            "WHERE NOT elementId(r) IN $touched "
            "WITH DISTINCT r "
            "SET r.flow_weight = coalesce(r.flow_weight, $default) * (1 - $mu)"
        )
    else:
        import falkordb_forms as _fforms  # ENC-TSK-T85-0K

        cypher = _fforms.decay_cypher(edge_union)
    try:
        with _graph_repo.as_repository(driver).session() as session:
            session.run(
                cypher, touched=touched_edge_ids, mu=mu, default=FLOW_WEIGHT_DEFAULT,
            ).consume()
    except Exception:
        logger.exception("[ERROR] flow_weight decay pass failed")


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def run_refresh(driver, s3_client, event: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """ENC-FTR-108 Ph2 standing refresh entrypoint. Never raises -- returns a
    result dict with ok=False and a reason on any failure so the caller
    (lambda_function._handle_refresh_flow_weight) can log without crashing
    the invocation.
    """
    event = event or {}

    # Lazily bind to lambda_function's already-resolved config so the bucket/
    # prefix/edge-weight-topology stay byte-identical to the emit side and to
    # the hybrid-scoring edge set, rather than re-deriving a second copy that
    # could drift (ENC-ISS-178-style hazard). Deferred import -- see module
    # docstring: safe because this function only runs after lambda_function
    # has finished its own module-level execution.
    import lambda_function as lf

    bucket = str(event.get("bucket") or lf.PATHWAY_TELEMETRY_BUCKET or "").strip()
    prefix = str(event.get("prefix") or lf.PATHWAY_TELEMETRY_PREFIX or "").strip()
    max_objects = int(event.get("max_objects") or FLOW_WEIGHT_MAX_OBJECTS_PER_RUN)
    delta = float(event.get("delta") or FLOW_WEIGHT_DELTA)
    mu = float(event.get("mu") or FLOW_WEIGHT_MU)

    if not bucket:
        # Mirrors the emit-side degradation (lf._emit_pathway_telemetry): when
        # PATHWAY_TELEMETRY_BUCKET is unset, telemetry only reaches CloudWatch
        # logs, which this batch job cannot aggregate from. No-op rather than
        # error, so an un-configured environment is silent, not alarming.
        logger.info("[INFO] flow_weight refresh skipped: no PATHWAY_TELEMETRY_BUCKET configured")
        return {"ok": True, "applied": False, "reason": "PATHWAY_TELEMETRY_BUCKET unset"}

    # DVP-TSK-B20 (isolation W4g): the configured telemetry bucket is read through content_store (legacy-pinned until the
    # delta). An explicit event["bucket"] that differs from it is some other bucket -- keep the raw legacy read for it.
    store = lf._content_store(s3_client) if bucket == (lf.PATHWAY_TELEMETRY_BUCKET or "").strip() else None

    watermark = _get_watermark(driver)
    stamped = _stamped(driver)
    pending = 0
    if stamped:
        # ENC-TSK-T85-0K: a cycle that did not finish is replayed with the SAME telemetry objects and the SAME id; a larger set would
        # count the hits of the first part twice (the stamp only protects within one id).
        try:
            pending = _get_pending(driver)
        except Exception:
            logger.exception("[ERROR] flow_weight pending-cycle read failed; cycle not started")
            return {"ok": False, "applied": False, "reason": "pending cycle unreadable"}
    try:
        objects = _list_new_telemetry_objects(s3_client, bucket, prefix, watermark, max_objects, store=store, strict=stamped)
    except Exception:
        return {"ok": False, "applied": False, "reason": "telemetry listing failed"}
    if stamped and pending > watermark:
        replay = [o for o in objects if o[1] <= pending]
        if replay:
            objects = replay
        else:
            # The telemetry objects of the unfinished cycle are gone (expired or removed): a pending cycle that can never be replayed would
            # block every later cycle, so it is cleared and the cycle starts from what is there. Its hits are lost, not counted twice.
            logger.warning("[WARNING] flow_weight pending cycle %d has no telemetry object left; clearing it and starting a new cycle", pending)
            if not _set_pending(driver, 0):
                return {"ok": False, "applied": False, "reason": "pending cycle not cleared"}
            pending = 0
    if not objects:
        logger.info("[INFO] flow_weight refresh: no new telemetry since watermark=%d — no-op cycle", watermark)
        return {
            "ok": True, "applied": False,
            "reason": "no new telemetry since watermark",
            "watermark_epoch_ms": watermark,
        }

    new_watermark = objects[-1][1]  # last object actually processed, not "now" (see cap handling)
    cycle = _cycle_id(new_watermark) if stamped else None
    if stamped and pending != new_watermark and not _set_pending(driver, new_watermark):
        return {"ok": False, "applied": False, "reason": "pending cycle not recorded"}

    flow_by_edge = _aggregate_hit_flow(s3_client, bucket, objects, store=store, by_key=stamped)
    stats = {"matched": 0, "skipped": 0}
    edge_types = sorted(lf.GRAPH_EDGE_WEIGHTS.keys())
    if stamped:
        touched = _apply_reinforcement(driver, flow_by_edge, delta, mu, cycle=cycle, stats=stats) if flow_by_edge else []
        decayed_ok = touched is not None and _apply_decay(driver, touched, mu, edge_types, cycle=cycle) is not False
        if not decayed_ok:
            logger.error("[ERROR] flow_weight refresh cycle %s not finished; watermark stays %d, the cycle is replayed whole (stamped, safe)",
                         cycle, watermark)
            return {"ok": False, "applied": False, "reason": "cycle not finished", "cycle": cycle,
                    "watermark_epoch_ms": watermark}
        if _set_watermark(driver, new_watermark):
            _set_pending(driver, 0)  # only after the watermark moved; else the next run replays this same cycle
    else:
        touched = _apply_reinforcement(driver, flow_by_edge, delta, mu, stats=stats) if flow_by_edge else []
        _apply_decay(driver, touched, mu, edge_types)
        _set_watermark(driver, new_watermark)

    logger.info(
        "[SUCCESS] flow_weight refresh applied: objects=%d hit_edges=%d submitted=%d matched=%d skipped=%d "
        "decay_edge_types=%d watermark %d -> %d",
        len(objects), len(flow_by_edge), len(touched), stats["matched"], stats["skipped"], len(edge_types), watermark, new_watermark,
    )
    return {
        "ok": True,
        "applied": True,
        "objects_scanned": len(objects),
        "edges_reinforced": len(touched),
        "edges_matched": stats["matched"],
        "edges_skipped": stats["skipped"],
        "decay_edge_types": edge_types,
        "watermark_epoch_ms": new_watermark,
        "delta": delta,
        "mu": mu,
    }
