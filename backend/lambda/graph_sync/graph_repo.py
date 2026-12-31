"""ENC-TSK-S47-0C (ENC-PLN-104 W6b.3): graph repository seam for graph_sync.

lambda_function.py builds Cypher with its existing helpers (_upsert_node, _reconcile_edges,
_merge_placeholder, ...) against a capturing transaction; the repository decides how the
captured statements reach the store. Neo4jRepository commits every staged record of a stream
batch in ONE write transaction: identical statements across records are collapsed into one
``UNWIND $__rows AS __row CALL { WITH __row <statement> }`` each. The ENC-TSK-Q62 FalkorDB
adapter implements the same GraphRepository surface.

Ordering contract (why grouping is safe):
  * a record's own statements keep their order (each statement is placed at a level strictly
    above the record's previous statement; levels run in ascending order);
  * a node key (label, record_id) appears at most once per wave; a repeat starts a new wave,
    so two versions of one record never interleave (owner-scoped reconcile, ENC-TSK-S33,
    deletes and re-creates only the edges the record owns, so distinct keys commute);
  * any non-batched graph access (repo.session()) flushes the pending batch first.

Failure contract: if the batch transaction fails (or a statement cannot be rewritten), each
staged record is re-run in its own transaction with its original, unrewritten statements, so
ReportBatchItemFailures still names the failing record; the record is marked
batch_tx_fallback = True.
"""
from __future__ import annotations

import json
import logging
import os
import re
import contextlib
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)

NodeKey = Tuple[str, str]

_PARAM_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")
# A WITH clause drops every variable it does not name; carry __row through it. STARTS/ENDS WITH
# are string predicates, not clauses.
_WITH_RE = re.compile(r"(?<![A-Za-z_])(?<!STARTS )(?<!ENDS )WITH\s+(DISTINCT\s+)?(?!\*)")
_RETURN_RE = re.compile(r"(?<![A-Za-z_])RETURN\s+(.*)$", re.S)
_ALIAS_RE = re.compile(r"\bAS\s+([A-Za-z_][A-Za-z0-9_]*)\s*$")


# (label, property) -> Neo4j vector index name. The ONE mapping in Enceladus; the migration
# tools/neo4j-migrations/001-hnsw-vector-indexes-governed-records.cypher creates these indexes and a
# unit test fails when the two differ. The Neo4j adapter maps back to the index name; other
# adapters use label and property directly (contract amendment A3).
VECTOR_INDEXES = {
    ("Task", "embedding"): "governed_task_embedding",
    ("Issue", "embedding"): "governed_issue_embedding",
    ("Feature", "embedding"): "governed_feature_embedding",
    ("Plan", "embedding"): "governed_plan_embedding",
    ("Lesson", "embedding"): "governed_lesson_embedding",
    ("Document", "embedding"): "governed_document_embedding",
}


# The length of every stored embedding (graph_sync/embedding.py EMBEDDING_DIMENSIONS rejects any other; a test pins the two). FalkorDB has no
# function for the dimension of a vecf32 value (size() refuses it: "expected List, String, or Null but was VecF32"), so a reader on that
# engine passes this number where the Neo4j statement computes size(n.embedding).
EMBEDDING_DIMENSIONS = 256


def vector_index_name(label: str, prop: str) -> str:
    try:
        return VECTOR_INDEXES[(label, prop)]
    except KeyError:
        raise ValueError(f"no vector index for label {label!r} property {prop!r}") from None


# Relationship types the projection writes with a :Project node at one end (graph_sync: BELONGS_TO
# -> Project, and the recipe-to-project pair). Path search on engines without an in-search path
# predicate excludes them so no path can cross a Project hub. A test scans graph_sync for new ones
# and graph_query_api checks the live graph once per container (amendment A2).
PROJECT_EDGE_TYPES = ("BELONGS_TO", "RECIPE_SERVES_PROJECT", "PROJECT_SERVED_BY_RECIPE")


class UnsupportedOnEngine(RuntimeError):
    """The engine refuses this operation (graph data science, fulltext index procedures)."""


class UnbatchableStatement(ValueError):
    """A captured statement the UNWIND rewrite cannot express safely."""


class DeferredResult:
    """Stands in for a driver Result while a statement is staged. ``single()`` answers None at
    capture time; the committed row (or None) is attached after the transaction and handed to
    callbacks via ``resolve()``."""

    __slots__ = ("callbacks", "row")

    def __init__(self) -> None:
        self.callbacks: List[Callable[[Optional[Dict[str, Any]]], None]] = []
        self.row: Optional[Dict[str, Any]] = None

    def single(self, *args: Any, **kwargs: Any) -> None:
        return None

    def add_callback(self, fn: Callable[[Optional[Dict[str, Any]]], None]) -> None:
        self.callbacks.append(fn)

    def resolve(self) -> None:
        for fn in self.callbacks:
            fn(self.row)


class StagedStatement:
    __slots__ = ("query", "params", "deferred", "optional")

    def __init__(self, query: str, params: Dict[str, Any], optional: bool) -> None:
        self.query = query
        self.params = params
        self.deferred = DeferredResult()
        self.optional = optional


class StagedRecord:
    """One stream record's captured statements plus its per-record audit outcome."""

    def __init__(self, key: NodeKey) -> None:
        self.key = key
        self.statements: List[StagedStatement] = []
        self.post_commit: Optional[Callable[[], None]] = None
        self.meta: Any = None  # handler-owned (position, raw record, timestamps)
        self.guard_stats: Dict[str, int] = {}
        self.store_ms = 0.0
        self.store_calls = 0
        self.store_statements = 0
        self.batch_tx_fallback = False
        self.error: Optional[BaseException] = None

    def capture(self, optional: bool = False) -> "CaptureTx":
        return CaptureTx(self, optional)

    def resolve_results(self) -> None:
        for st in self.statements:
            st.deferred.resolve()


class CaptureTx:
    """Transaction stand-in: records ``tx.run`` calls instead of sending them."""

    def __init__(self, record: StagedRecord, optional: bool) -> None:
        self._record = record
        self._optional = optional

    def run(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> DeferredResult:
        params = dict(parameters or {})
        params.update(kwargs)
        st = StagedStatement(str(query), params, self._optional)
        self._record.statements.append(st)
        return st.deferred


class CaptureSession:
    """Session stand-in for helpers that take a session (e.g. _project_mutated_edge)."""

    def __init__(self, tx: CaptureTx) -> None:
        self._tx = tx

    def execute_write(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        return fn(self._tx, *args, **kwargs)


def _return_columns(query: str) -> List[str]:
    m = _RETURN_RE.search(query)
    if not m:
        return []
    items, depth, cur = [], 0, ""
    for ch in m.group(1):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            items.append(cur)
            cur = ""
        else:
            cur += ch
    items.append(cur)
    cols = []
    for item in items:
        am = _ALIAS_RE.search(item.strip())
        if not am:
            raise UnbatchableStatement(f"RETURN item without alias: {item.strip()!r}")
        cols.append(am.group(1))
    return cols


def rewrite_for_unwind(query: str) -> Tuple[str, List[str]]:
    """Rewrite one parameterised statement to run once per ``$__rows`` element.

    ``$name`` -> ``__row.name``; every inner WITH also carries ``__row``. Returns the wrapped
    query and the statement's RETURN aliases (projected beside ``__row.__i``)."""
    if "CALL {" in query or "UNION" in query or "__row" in query:
        raise UnbatchableStatement("nested subquery / UNION / reserved name")
    cols = _return_columns(query)
    inner = _WITH_RE.sub(lambda m: f"WITH {m.group(1) or ''}__row, ", query)
    inner = _PARAM_RE.sub(lambda m: f"__row.{m.group(1)}", inner)
    head = f"UNWIND $__rows AS __row CALL {{ WITH __row {inner} }} "
    if cols:
        return head + "RETURN __row.__i AS __i, " + ", ".join(cols), cols
    return head + "RETURN count(*) AS __n", []


class _Group:
    __slots__ = ("query", "cols", "rows", "level", "seq", "members")

    def __init__(self, query: str, cols: List[str], level: int, seq: int) -> None:
        self.query, self.cols, self.level, self.seq = query, cols, level, seq
        self.rows: List[Dict[str, Any]] = []
        self.members: List[StagedStatement] = []


def build_plan(records: List[StagedRecord]) -> List[List[_Group]]:
    """Waves of UNWIND groups. Raises UnbatchableStatement if any statement cannot be rewritten."""
    waves: List[List[_Group]] = []
    rewrite_cache: Dict[str, Tuple[str, List[str]]] = {}
    seen: Set[NodeKey] = set()
    groups: Dict[Tuple[str, int], _Group] = {}
    levels: Dict[str, List[int]] = {}

    def _close() -> None:
        if groups:
            waves.append(sorted(groups.values(), key=lambda g: (g.level, g.seq)))

    for rec in records:
        if rec.key in seen:
            _close()
            seen, groups, levels = set(), {}, {}
        seen.add(rec.key)
        prev = -1
        involved: Set[int] = set()
        for st in rec.statements:
            if st.query not in rewrite_cache:
                rewrite_cache[st.query] = rewrite_for_unwind(st.query)
            wrapped, cols = rewrite_cache[st.query]
            floor = prev + 1
            usable = [lv for lv in levels.get(st.query, []) if lv >= floor]
            level = min(usable) if usable else floor
            g = groups.get((st.query, level))
            if g is None:
                g = groups[(st.query, level)] = _Group(wrapped, cols, level, len(groups))
                levels.setdefault(st.query, []).append(level)
            row = dict(st.params)
            row["__i"] = len(g.members)
            g.rows.append(row)
            g.members.append(st)
            involved.add(id(g))
            prev = level
        rec.store_statements = len(involved)
    _close()
    return waves


class GraphRepository:
    """Store-agnostic surface graph_sync writes through (Neo4j today, FalkorDB via ENC-TSK-Q62)."""

    batching = False

    def session(self, **kwargs: Any) -> Any:  # non-batched access; flushes the pending batch first
        raise NotImplementedError

    def prefetch_node_state(self, keys: Iterable[NodeKey]) -> None:
        raise NotImplementedError

    def node_state(self, label: str, record_id: str) -> Dict[str, Any]:
        raise NotImplementedError

    def begin_record(self, key: NodeKey) -> StagedRecord:
        return StagedRecord(key)

    def stage(self, record: StagedRecord, version_seq: Any = None, embedding_hash: Optional[str] = None) -> None:
        raise NotImplementedError

    def take_last_staged(self) -> Optional[StagedRecord]:
        raise NotImplementedError

    def flush(self) -> None:
        raise NotImplementedError

    # ---- read surface + lifecycle (ENC-TSK-T83-0A) -------------------------------------
    engine = "unknown"

    def read(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> List[Dict[str, Any]]:
        """Run one read statement in a read transaction; rows come back as plain dicts."""
        raise NotImplementedError

    def health(self, timeout_s: Optional[float] = None) -> Dict[str, Any]:
        """Liveness probe: ``{"engine", "healthy", "latency_ms", ["error"]}``; never raises."""
        raise NotImplementedError

    def query(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> List[Any]:
        """Auto-commit read returning every record (Record-like: ``rec["x"]`` / ``rec.get``).
        Same access mode as the pre-seam ``session.run`` call sites, so Aura behaviour is
        unchanged. Score columns come back on Neo4j's scale (``scores_on_neo4j_scale``): an
        engine whose native scale differs converts inside its adapter, never at call sites."""
        raise NotImplementedError

    def query_one(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Optional[Any]:
        """Like ``query`` but returns the single record (``None`` when there is none)."""
        raise NotImplementedError

    def vector_search(self, label: str, prop: str, embedding: Any, k: int, *,
                      project_id: Optional[str] = None, exclude_superseded: bool = True) -> List[Any]:
        """Nearest nodes of ``label`` by ``prop`` embedding. Rows: rid, score (Neo4j scale), labels."""
        raise NotImplementedError

    def vector_neighbors(self, label: str, prop: str, k: int, threshold: float, *,
                         project_id: str) -> List[Any]:
        """Near-duplicate pairs inside one project: for every node of ``label`` with an embedding,
        its k nearest other nodes with score >= threshold. Rows: a, b, score, a_ts, b_ts."""
        raise NotImplementedError

    scores_on_neo4j_scale = True
    engine_name = "unknown"
    supports_gds = False

    def write(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Dict[str, int]:
        """Auto-commit write. Returns counters: nodes_created, nodes_deleted, relationships_created,
        relationships_deleted, properties_set (an absent key means 0)."""
        raise NotImplementedError

    def require_gds(self) -> None:
        """Raise UnsupportedOnEngine unless this engine runs graph data science procedures."""
        if not self.supports_gds:
            raise UnsupportedOnEngine(f"graph data science is not available on engine {self.engine_name!r}")

    def verify_connectivity(self) -> None:
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError

    @property
    def driver(self) -> Any:
        """Underlying engine handle. Transitional: call sites move onto read()/session() in
        ENC-TSK-T83-0B..0G; after ENC-TSK-T83-0H nothing outside this module touches it."""
        raise NotImplementedError


class Neo4jRepository(GraphRepository):
    """Neo4j implementation. ``driver`` is the module-level driver (built once per container);
    ``session_wrapper`` wraps non-batched sessions (per-record stage timing); ``on_commit`` is
    called with the flushed StagedRecords, in stream order, after every flush."""

    def __init__(self, driver: Any, *, session_wrapper: Callable[[Any], Any] = lambda s: s,
                 on_commit: Callable[[List[StagedRecord]], None] = lambda recs: None,
                 batching: bool = True, state_property_hash: str = "embedding_text_hash") -> None:
        self._driver = driver
        self._wrap = session_wrapper
        self._on_commit = on_commit
        self.batching = batching
        self._hash_prop = state_property_hash
        self._pending: List[StagedRecord] = []
        self._last: Optional[StagedRecord] = None
        self._state: Dict[NodeKey, Dict[str, Any]] = {}
        self._carry_ms = 0.0  # node-state reads, folded into the next batch's per-record share

    engine = "neo4j"  # legacy string; seam code reads engine_name (contract DOC-6D90798EF35E)
    engine_name = "neo4j"
    supports_gds = True

    @property
    def driver(self) -> Any:
        return self._driver

    # ---- read surface + lifecycle (ENC-TSK-T83-0A) -------------------------------------
    def read(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> List[Dict[str, Any]]:
        params = dict(parameters or {})
        params.update(kwargs)

        def _work(tx: Any) -> List[Dict[str, Any]]:
            return [_row_dict(r) or {} for r in tx.run(query, **params)]

        with self._driver.session() as s:
            return s.execute_read(_work)

    def query(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> List[Any]:
        params = dict(parameters or {})
        params.update(kwargs)
        with self._driver.session() as s:
            return list(s.run(query, **params))

    def vector_search(self, label: str, prop: str, embedding: Any, k: int, *,
                      project_id: Optional[str] = None, exclude_superseded: bool = True) -> List[Any]:
        index_name = vector_index_name(label, prop)
        where = []
        if project_id is not None:
            where.append("node.project_id = $project_id")
        if exclude_superseded:
            where.append("node.superseded_by IS NULL")
        cypher = (
            "CALL db.index.vector.queryNodes($index_name, $k, $query_embedding) "
            "YIELD node, score "
            + ("WHERE " + " AND ".join(where) + " " if where else "")
            + "RETURN node.record_id AS rid, score, labels(node) AS labels"
        )
        return self.query(cypher, index_name=index_name, k=k, query_embedding=embedding,
                          project_id=project_id)

    def vector_neighbors(self, label: str, prop: str, k: int, threshold: float, *,
                         project_id: str) -> List[Any]:
        index_name = vector_index_name(label, prop)
        cypher = (
            f"MATCH (n:`{label}`) "
            "WHERE n.project_id = $project_id "
            "AND n.superseded_by IS NULL "
            f"AND n.{prop} IS NOT NULL "
            f"CALL db.index.vector.queryNodes($index_name, $k, n.{prop}) "
            "YIELD node AS m, score "
            "WHERE m.record_id <> n.record_id "
            "AND m.project_id = $project_id "
            "AND m.superseded_by IS NULL "
            "AND score >= $threshold "
            "RETURN n.record_id AS a, m.record_id AS b, score AS score, "
            "n.created_at AS a_ts, m.created_at AS b_ts"
        )
        return self.query(cypher, project_id=project_id, index_name=index_name, k=int(k),
                          threshold=float(threshold))

    def write(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Dict[str, int]:
        params = dict(parameters or {})
        params.update(kwargs)
        with self._driver.session() as s:
            counters = s.run(query, **params).consume().counters
        keys = ("nodes_created", "nodes_deleted", "relationships_created", "relationships_deleted",
                "properties_set")
        return {k: int(getattr(counters, k, 0) or 0) for k in keys}

    def query_one(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Optional[Any]:
        params = dict(parameters or {})
        params.update(kwargs)
        with self._driver.session() as s:
            return s.run(query, **params).single()

    def verify_connectivity(self) -> None:
        self._driver.verify_connectivity()

    def health(self, timeout_s: Optional[float] = None) -> Dict[str, Any]:
        t0 = time.perf_counter()
        try:
            self._driver.verify_connectivity()
            return {"engine": self.engine_name, "healthy": True,
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1)}
        except Exception as exc:  # noqa: BLE001 - a probe reports, never raises
            return {"engine": self.engine_name, "healthy": False,
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1), "error": str(exc)}

    def close(self) -> None:
        self._driver.close()

    # ---- non-batched path --------------------------------------------------------------
    def session(self, **kwargs: Any) -> Any:
        self.flush()
        return self._wrap(self._driver.session(**kwargs))

    # ---- node state (version_seq idempotence + embedding hash) -------------------------
    def _read_state(self, keys: Iterable[NodeKey]) -> None:
        by_label: Dict[str, List[str]] = {}
        for label, rid in keys:
            if (label, rid) not in self._state:
                by_label.setdefault(label, []).append(rid)
        if not by_label:
            return

        def _work(tx: Any) -> List[Tuple[str, Dict[str, Any]]]:
            out = []
            for label, rids in by_label.items():
                res = tx.run(
                    f"UNWIND $rids AS rid MATCH (n:{label} {{record_id: rid}}) "
                    f"RETURN rid AS rid, n.version_seq AS v, n.{self._hash_prop} AS h",
                    rids=rids,
                )
                for row in res:
                    out.append((label, row))
            return out

        t0 = time.perf_counter()
        try:
            with self._driver.session() as s:
                rows = s.execute_read(_work)
        finally:
            self._carry_ms += (time.perf_counter() - t0) * 1000.0
        for label, rids in by_label.items():
            for rid in rids:
                self._state[(label, rid)] = {"v": None, "h": ""}
        for label, row in rows if isinstance(rows, list) else []:
            v, h = row["v"], row["h"]
            self._state[(label, str(row["rid"]))] = {
                "v": int(v) if v is not None else None,
                "h": str(h) if h is not None else "",
            }

    def prefetch_node_state(self, keys: Iterable[NodeKey]) -> None:
        keys = list(keys)
        if not keys:
            return
        try:
            self._read_state(keys)
        except Exception:  # noqa: BLE001 - prefetch is an optimisation; misses read singly
            logger.warning("[WARNING] graph node-state prefetch failed; falling back to per-record reads",
                           exc_info=True)
            for k in keys:
                self._state.pop(k, None)

    def node_state(self, label: str, record_id: str) -> Dict[str, Any]:
        key = (label, record_id)
        if key not in self._state:
            self._read_state([key])
        return self._state[key]

    # ---- staging -----------------------------------------------------------------------
    def stage(self, record: StagedRecord, version_seq: Any = None, embedding_hash: Optional[str] = None) -> None:
        state = self._state.setdefault(record.key, {"v": None, "h": ""})
        if version_seq is not None:
            state["v"] = int(version_seq)
        if embedding_hash is not None:
            state["h"] = embedding_hash
        self._pending.append(record)
        self._last = record

    def take_last_staged(self) -> Optional[StagedRecord]:
        rec, self._last = self._last, None
        return rec

    def flush(self) -> None:
        records, self._pending = self._pending, []
        if not records:
            return
        carry, self._carry_ms = self._carry_ms, 0.0
        try:
            waves = build_plan(records)
            t0 = time.perf_counter()
            with self._driver.session() as s:
                s.execute_write(lambda tx: _run_waves(tx, waves))
            share = (carry + (time.perf_counter() - t0) * 1000.0) / len(records)
            for rec in records:
                rec.store_ms, rec.store_calls = share, 1
        except Exception:  # noqa: BLE001 - per-record fallback keeps batchItemFailures exact
            logger.warning("[WARNING] graph batch transaction failed for %d records; "
                           "falling back to per-record transactions", len(records), exc_info=True)
            for rec in records:
                self._run_single(rec)
        self._on_commit(records)

    def _run_single(self, rec: StagedRecord) -> None:
        rec.batch_tx_fallback = True
        rec.store_ms = rec.store_calls = rec.store_statements = 0
        required = [st for st in rec.statements if not st.optional]
        optional = [st for st in rec.statements if st.optional]
        for part, must in ((required, True), (optional, False)):
            if not part:
                continue
            t0 = time.perf_counter()
            try:
                with self._driver.session() as s:
                    s.execute_write(lambda tx: _run_plain(tx, part))
            except Exception as exc:  # noqa: BLE001
                if must:
                    rec.error = exc
                    return
                logger.exception("[ERROR] optional graph statements failed for %s; primary projection preserved",
                                 rec.key)
            finally:
                rec.store_calls += 1
                rec.store_statements += len(part)
                rec.store_ms += (time.perf_counter() - t0) * 1000.0


def _row_dict(row: Any) -> Optional[Dict[str, Any]]:
    if row is None:
        return None
    if hasattr(row, "data"):
        return row.data()
    return dict(row)


def _run_plain(tx: Any, statements: List[StagedStatement]) -> None:
    for st in statements:
        res = tx.run(st.query, **st.params)
        st.deferred.row = _row_dict(res.single()) if st.deferred.callbacks and res is not None else None


def _run_waves(tx: Any, waves: List[List[_Group]]) -> None:
    for wave in waves:
        for g in wave:
            res = tx.run(g.query, __rows=g.rows)
            if not g.cols:
                if res is not None and hasattr(res, "consume"):
                    res.consume()
                continue
            for st in g.members:
                st.deferred.row = None
            for row in res or []:
                d = _row_dict(row) or {}
                g.members[int(d.pop("__i"))].deferred.row = d


# ---------------------------------------------------------------------------------------
# Dual-write (ENC-TSK-T85-0C, BRD V5-FR-2). The primary engine stays authoritative: its flush runs
# exactly as before, and only AFTER it returns are the committed records' statements replayed on
# a secondary engine, inside a bounded wait. A secondary failure, timeout or missing setting is
# recorded in an outcome and never raised, never delays the primary beyond the wait, and never
# changes a record's primary result. Off unless GRAPH_DUAL_WRITE=on.
# ---------------------------------------------------------------------------------------
Statements = List[Tuple[str, Dict[str, Any]]]


class SecondaryOutcome:
    """What happened to one record on the secondary: ``ok`` True, or False with ``error``."""

    __slots__ = ("record", "ok", "error", "ms", "what")

    def __init__(self, record: Optional[StagedRecord], ok: bool, error: Optional[str], ms: float,
                 what: str = "") -> None:
        self.record = record  # None for a non-batched (direct session) write
        self.what = what
        self.ok = ok
        self.error = error
        self.ms = ms


# The compute template's GraphEngineStage (neo4j, dual-write, falkordb) is written into GRAPH_ENGINE as is. At
# "dual-write" Neo4j is still the primary engine for every read and write; the secondary replay is what changes.
NEO4J_FAMILY = ("neo4j", "dual-write")


def dual_write_enabled(stage: Optional[str] = None) -> bool:
    """On when the stage is dual-write (GRAPH_ENGINE written by the template) or GRAPH_DUAL_WRITE says on."""
    st = (stage or os.environ.get("GRAPH_ENGINE") or "").strip().lower()
    return st == "dual-write" or (os.environ.get("GRAPH_DUAL_WRITE") or "off").strip().lower() in ("on", "true", "1")


_EMBEDDING_SET_RE = re.compile(r"(\.embedding\s*=\s*)\$(\w+)")


def to_secondary_dialect(query: str) -> str:
    """The one rewrite the secondary needs. A plain list property is an ordinary array on FalkorDB, which no vector
    index sees; an embedding must be stored as vecf32(...). Every other statement replays unchanged."""
    return _EMBEDDING_SET_RE.sub(r"\1vecf32($\2)", query)


SECONDARY_TIME_MARGIN_S = 3.0
SKIPPED_NO_TIME = "skipped, no time left"  # the reason a record carries when the second engine was not tried (ENC-TSK-T85-0R)


class SecondaryBudgetExceeded(RuntimeError):
    """The sink stopped before the next statement because the time budget was used up."""


def lambda_invoke_sink(function_name: str, graph: str, *, client: Any = None,
                       call_timeout_s: float = 2.0) -> Callable[..., None]:
    """Sink that replays statements on the in-network graph function (``op=query``) by direct
    invoke. The function holds the FalkorDB connection; callers never see its credentials.

    Bounds: no retry (``total_max_attempts`` 1, so a timed-out statement is never applied twice),
    the read timeout is ``call_timeout_s`` (set to the repository's wait), and the sink takes an
    optional ``deadline`` (a ``time.perf_counter()`` value): before each statement it stops, raising
    SecondaryBudgetExceeded, once the deadline has passed. So the worst case of one sink call is the
    time left when it starts plus ONE statement call (at most connect timeout plus read timeout)."""
    holder: Dict[str, Any] = {}

    def _sink(statements: Statements, deadline: Optional[float] = None) -> None:
        if "c" not in holder:
            if client is not None:
                holder["c"] = client
            else:
                import boto3
                from botocore.config import Config

                holder["c"] = boto3.client("lambda", config=Config(
                    retries={"total_max_attempts": 1}, read_timeout=max(float(call_timeout_s), 0.5),
                    connect_timeout=min(max(float(call_timeout_s), 0.5), 2.0)))
        for query, params in statements:
            if deadline is not None and time.perf_counter() >= deadline:
                raise SecondaryBudgetExceeded("secondary wait exceeded inside a record")
            payload = json.dumps({"op": "query", "graph": graph, "cypher": to_secondary_dialect(query),
                                  "params": params}, default=str).encode()
            resp = holder["c"].invoke(FunctionName=function_name, InvocationType="RequestResponse",
                                      Payload=payload)
            if resp.get("FunctionError"):
                raw = resp["Payload"].read() if hasattr(resp.get("Payload"), "read") else resp.get("Payload")
                raise RuntimeError(f"secondary function error: {str(raw)[:300]}")

    return _sink


def sink_from_env(wait_s: Optional[float] = None) -> Optional[Callable[..., None]]:
    fn = (os.environ.get("GRAPH_DUAL_WRITE_FUNCTION") or os.environ.get("FALKORDB_FUNCTION_NAME") or "").strip()
    graph = os.environ.get("GRAPH_DUAL_WRITE_GRAPH", "").strip()
    if not fn or not graph:
        return None
    if wait_s is None:
        try:
            wait_s = float(os.environ.get("GRAPH_DUAL_WRITE_WAIT_S", "2.0"))
        except ValueError:
            wait_s = 2.0
    return lambda_invoke_sink(fn, graph, call_timeout_s=wait_s)


class _FunctionReadSession:
    """The session shape graph_query_api's readers use (``with repo.session() as s: s.run(text, **params)``), over
    FunctionReadRepository.read: rows as plain dicts, the same bound and budget, no write path."""

    def __init__(self, repo: "FunctionReadRepository") -> None:
        self._repo = repo

    def __enter__(self) -> "_FunctionReadSession":
        return self

    def __exit__(self, *exc: Any) -> bool:
        return False

    def run(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> List[Dict[str, Any]]:
        params = dict(parameters or {})
        params.update(kwargs)
        return self._repo._rows(query, params, read_only=True)


class FunctionReadRepository(GraphRepository):
    """Read-only repository over the in-network graph function (``op=query``), for comparing a
    second engine against the primary (ENC-TSK-T85-0D). ``query``/``query_one``/``read`` return
    rows as plain dicts keyed by the column names the function reports. No write method. A statement run through
    ``session()`` is sent ``read_only``, so the engine refuses a write there. ``read``/``query``/``query_one`` called
    directly are not: the export's ``CALL db.*`` reads go that way and are not proven on the engine as read-only calls.

    Time bound, stated exactly (ENC-TSK-T85-0G): the client never retries (``total_max_attempts`` 1:
    in botocore ``max_attempts`` counts RETRIES, so a read timeout would run twice), each read times
    out after ``read_timeout_s`` (default 8), and one budget of ``budget_s`` (default 20) counted from
    the first call covers every read of this repository: a read that would start after it raises
    SecondaryBudgetExceeded. The worst case is the budget plus ONE read (budget + connect + read
    timeout), not the sum of all reads."""

    engine = "falkordb"
    engine_name = "falkordb"

    def __init__(self, function_name: str, graph: str, *, client: Any = None, read_timeout_s: float = 8.0,
                 budget_s: float = 20.0, endpoint_url: Optional[str] = None) -> None:
        self._fn = function_name
        self._graph = graph
        self._client = client
        self._read_timeout_s = float(read_timeout_s)
        self._budget_s = float(budget_s)
        self._endpoint_url = endpoint_url
        self._t0: Optional[float] = None
        self._cap_read = False
        self._cap: Optional[int] = None

    def _invoke(self, op: str, **fields: Any) -> Dict[str, Any]:
        now = time.perf_counter()
        if self._t0 is None:
            self._t0 = now
        elif now - self._t0 >= self._budget_s:
            raise SecondaryBudgetExceeded(f"comparison budget of {self._budget_s:g} s used up")
        if self._client is None:
            import boto3
            from botocore.config import Config

            kwargs: Dict[str, Any] = {"config": Config(retries={"total_max_attempts": 1},
                                                       read_timeout=self._read_timeout_s, connect_timeout=2)}
            if self._endpoint_url:
                kwargs["endpoint_url"] = self._endpoint_url
            self._client = boto3.client("lambda", **kwargs)
        payload = json.dumps(dict(fields, op=op), default=str).encode()
        resp = self._client.invoke(FunctionName=self._fn, InvocationType="RequestResponse", Payload=payload)
        raw = resp["Payload"].read() if hasattr(resp.get("Payload"), "read") else resp.get("Payload")
        self.last_response_bytes = len(raw or b"")  # ENC-TSK-T85-0J: the export sizes its pages by what came back
        if resp.get("FunctionError"):
            raise RuntimeError(f"graph function error: {str(raw)[:300]}")
        return json.loads(raw or b"{}")

    last_response_bytes = 0

    def session(self, **kwargs: Any) -> "_FunctionReadSession":
        return _FunctionReadSession(self)

    def read(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> List[Dict[str, Any]]:
        params = dict(parameters or {})
        params.update(kwargs)
        return self._rows(query, params)

    def _rows(self, query: str, params: Dict[str, Any], *, read_only: bool = False) -> List[Dict[str, Any]]:
        flags = {"read_only": True} if read_only else {}
        body = self._invoke("query", graph=self._graph, cypher=query, params=params, **flags)
        if isinstance(body, dict) and body.get("error"):  # never an empty list for a refused or oversized read
            if body.get("error") == "reply_too_large":  # "payload size exceeded" is what the export reads to halve its page
                raise GraphReplyTooLarge(f"graph function reply too large, payload size exceeded ({body.get('bytes')} bytes)")
            if engine_time_limit(body.get("error")):
                raise GraphQueryTimeLimit(f"the engine ended the statement at its time limit: {str(body.get('error'))[:200]}")
            raise GraphFunctionError(f"graph function error: {str(body.get('error'))[:300]}")
        header = [h[1] if isinstance(h, (list, tuple)) and len(h) > 1 else h for h in body.get("header") or []]
        rows = [dict(zip(header, row)) for row in body.get("rows") or []]
        cap = self.result_cap() if len(rows) > 1 else None  # one row (the counts) is never a cut list: no extra call for it
        if cap and len(rows) >= cap:
            raise GraphResultCapReached(f"a read returned {len(rows)} rows, the engine's RESULTSET_SIZE ({cap}): it may be cut")
        return rows

    def result_cap(self) -> Optional[int]:
        """RESULTSET_SIZE as FunctionEngine.result_cap reads it (health config, else GRAPH_FUNCTION_RESULT_CAP, else
        10000; -1 or 0 = unlimited), asked once per repository."""
        if not self._cap_read:
            body = self._invoke("health", graph=self._graph)
            try:
                v = (body.get("config") or {}).get("RESULTSET_SIZE")
                if v is None:
                    v = os.environ.get("GRAPH_FUNCTION_RESULT_CAP", DEFAULT_RESULT_CAP)
                v = int(v)
            except (TypeError, ValueError):
                v = DEFAULT_RESULT_CAP
            self._cap, self._cap_read = (v if v > 0 else None), True
        return self._cap

    def query(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> List[Any]:
        return self.read(query, parameters, **kwargs)

    def query_one(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Optional[Any]:
        rows = self.read(query, parameters, **kwargs)
        return rows[0] if rows else None

    def health(self, timeout_s: Optional[float] = None) -> Dict[str, Any]:
        t0 = time.perf_counter()
        try:
            self._invoke("health")
            return {"engine": self.engine_name, "healthy": True,
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1)}
        except Exception as exc:  # noqa: BLE001
            return {"engine": self.engine_name, "healthy": False,
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1), "error": str(exc)}

    def verify_connectivity(self) -> None:
        self._invoke("health")

    def close(self) -> None:
        self._client = None


def function_read_repository_from_env(budget_var: str = "GRAPH_STATS_COMPARE_BUDGET_S",
                                      budget_default: float = 20.0) -> Optional[FunctionReadRepository]:
    """``budget_var`` / ``budget_default`` name the time budget of the whole comparison (ENC-TSK-T85-0D: the
    Fiedler comparison walks the graph breadth first, many reads, so it has its own budget)."""
    fn = (os.environ.get("GRAPH_DUAL_WRITE_FUNCTION") or os.environ.get("FALKORDB_FUNCTION_NAME") or "").strip()
    graph = os.environ.get("GRAPH_DUAL_WRITE_GRAPH", "").strip()
    if not (fn and graph):
        return None

    def _f(name: str, default: float) -> float:
        try:
            return float(os.environ.get(name, default))
        except ValueError:
            return default

    return FunctionReadRepository(fn, graph, read_timeout_s=_f("GRAPH_STATS_COMPARE_READ_TIMEOUT_S", 8.0),
                                  budget_s=_f(budget_var, budget_default))


# ----------------------------------------------------------------------------------------------------------------
# ENC-TSK-T87-0F (ENC-PLN-111 W2.5): the function-backed engine. With the stage falkordb and FALKORDB_FUNCTION_NAME set
# the readers run on FalkorDB THROUGH the in-network graph function (op query / transaction / health) instead of a direct
# connection. The engine below is the object io-kit's FalkorDBRepository needs (query, execute, transaction,
# module_version, graph_config); nothing changes while the stage is neo4j or dual-write because this code is only
# reached from the falkordb branch of open_repository / bind_repository. Reply shape (DOC-8522F1D7D3E8): rows as
# header + rows, graph values as {"$graph": "node" | "relationship" | "path", ...} with ids, counters on every reply,
# {"error": "reply_too_large"} instead of a cut list.
# ----------------------------------------------------------------------------------------------------------------
GRAPH_MARKER = "$graph"   # marker key of a graph value in a function reply (DOC-8522F1D7D3E8, the lead's final format)
MIN_VECTOR_MODULE = 60000
FUNCTION_CALL_TIMEOUT_S = 15.0   # the engine ends a statement after 10 s on gamma (TIMEOUT_DEFAULT); a call over this raises, it is never cut. Check against each caller's own timeout.
DEFAULT_RESULT_CAP = 10000        # the engine's own RESULTSET_SIZE default, checked against when the function does not report one
ENGINE_CACHE_TTL_S = 300.0        # how long a container keeps the function's health reply (module version) and the vector index list
FUNCTION_PAGE_SIZE = 200         # nodes per vector_neighbors page; setting GRAPH_FUNCTION_PAGE_SIZE (measure on the host)
_COUNTER_KEYS = ("nodes_created", "nodes_deleted", "relationships_created", "relationships_deleted", "properties_set")
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class GraphReplyTooLarge(RuntimeError):
    """A function reply passed the size limit (the function says so, or Lambda refused the payload). Never a cut result."""


class GraphQueryTimeLimit(RuntimeError):
    """The ENGINE ended a statement at its own time limit (FalkorDB 'Query timed out', TIMEOUT_DEFAULT 10 s on gamma). Not a failure of the function or of
    the network (those stay GraphFunctionError): the graph is up and the same statement ends the same way each time, so it is not retryable."""


ENGINE_TIME_LIMIT_TEXT = "query timed out"      # the engine's own refusal; Lambda's "Task timed out after N seconds" and a botocore read timeout do not contain it


def engine_time_limit(text: Any) -> bool:
    return ENGINE_TIME_LIMIT_TEXT in str(text).lower()


class GraphFunctionError(RuntimeError):
    """The graph function (or the engine behind it) answered with an error."""


ENGINE_BUSY_TEXT = "max pending queries exceeded"     # the engine's own refusal when its queue of pending queries is full


class GraphEngineBusy(GraphFunctionError):
    """ENC-TSK-T87-1S: the ENGINE refused a statement because its queue of pending queries is full ("Max pending queries exceeded"). A
    GraphFunctionError (everything that caught that class still catches this one), but a caller that reads for an answer must NOT turn it
    into a short or empty result: it passes every swallowing site and ends as 503 GRAPH_BUSY, retryable. This module does not retry it (the
    graph function does, for this refusal only)."""


class GraphHeavyBusy(GraphEngineBusy):
    """ENC-TSK-V41-0A: the graph function refused a heavy query because its one heavy slot, and the places to wait for it, are taken.
    A GraphEngineBusy: nothing ran, the request can be repeated, and no caller turns it into a short answer."""


HEAVY_BUSY_ERROR = "heavy_query_busy"  # the function's own reply text (graph-function.yaml)


def engine_busy(text: Any) -> bool:
    return ENGINE_BUSY_TEXT in str(text).lower()


def is_engine_busy(exc: Optional[BaseException]) -> bool:
    """True when ``exc``, or what it was raised from or while handling, is a GraphEngineBusy. The layer words a refusal of a vector query as
    ``ValueError("no vector index on X.embedding: ...") from exc``: the class alone would hide it."""
    seen = 0
    while exc is not None and seen < 8:
        if isinstance(exc, GraphEngineBusy):
            return True
        exc = exc.__cause__ or exc.__context__
        seen += 1
    return False


class GraphResultCapReached(RuntimeError):
    """A read returned as many rows as the engine's RESULTSET_SIZE: the engine may have cut it, so it is an error, not a result."""


class GraphPageBudgetExceeded(RuntimeError):
    """A paged read would start after its time budget; the pages read so far are NOT returned as if complete."""


# ---------------------------------------------------------------------------------------
# ENC-TSK-T87-1P: ONE way to catch a refusal, with the layer attached or not. io-kit's layer (iokit_graph, a Lambda layer) raises
# classes of its own that carry this module's names: iokit_graph.seam.UnsupportedOnEngine (require_gds, prepare, the version
# check), iokit_graph.repository.UnbatchableStatement and iokit_graph.truncation.ResultTruncated. A caller that catches only this
# module's class never saw them: on FalkorDB every hybrid search ended in the general handler (GRAPH_UNAVAILABLE). A class that
# already inherits a builtin exception cannot be re-parented, so callers catch ``refusals("UnsupportedOnEngine")``: this module's
# class and, only when the layer is already loaded, the layer's class of the same refusal. Nothing is imported here (the layer's
# modules are looked up in sys.modules), so Neo4j and dual-write never touch the layer and their behaviour is unchanged.
# ---------------------------------------------------------------------------------------
_LAYER_REFUSALS = {
    "UnsupportedOnEngine": ("iokit_graph.seam", "UnsupportedOnEngine"),
    "UnbatchableStatement": ("iokit_graph.repository", "UnbatchableStatement"),
    "GraphResultCapReached": ("iokit_graph.truncation", "ResultTruncated"),
}


def refusals(name: str) -> Tuple[type, ...]:
    """The exception classes that mean refusal ``name``: this module's own class, then the layer's class of the same refusal
    when the layer is loaded. Usable directly in an ``except`` clause. Never imports the layer, never raises."""
    import sys

    own = globals()[name]
    where = _LAYER_REFUSALS.get(name)
    mod = sys.modules.get(where[0]) if where else None
    layer_cls = getattr(mod, where[1], None) if mod is not None else None
    if isinstance(layer_cls, type) and layer_cls is not own:
        return (own, layer_cls)
    return (own,)


class _GraphNode(dict):
    __hash__ = None  # type: ignore[assignment]

    def __init__(self, props: Dict[str, Any], labels: List[str], ident: Any = None) -> None:
        super().__init__(props)
        self.labels = list(labels)
        self.id = ident


class _GraphRel(dict):
    __hash__ = None  # type: ignore[assignment]

    def __init__(self, props: Dict[str, Any], rel_type: str, start: Any, end: Any, ident: Any = None) -> None:
        super().__init__(props)
        self.type, self.start_node, self.end_node, self.id = rel_type, start, end, ident


class _GraphPath:
    def __init__(self, nodes: List[Any], relationships: List[Any]) -> None:
        self.nodes, self.relationships = nodes, relationships

    def __len__(self) -> int:
        return len(self.relationships)


def _value_classes() -> Tuple[Any, Any, Any]:
    """io-kit's own value classes when its layer is attached (isinstance checks there keep working), else ours."""
    try:
        from iokit_graph.seam import NodeValue, PathValue, RelValue  # type: ignore[import-not-found]
        return NodeValue, RelValue, PathValue
    except Exception:  # noqa: BLE001 - layer not attached (tests, tools)
        return _GraphNode, _GraphRel, _GraphPath


def decode_graph_value(v: Any) -> Any:
    """A function-reply value to a contract value. Only a map that carries the marker key "$graph" is a graph value (node:
    id, labels, properties; relationship: id, type, start, end, properties; path: nodes, relationships in order); any other
    map, even one with a key "kind" equal to "node", stays a plain map."""
    if isinstance(v, list):
        return [decode_graph_value(x) for x in v]
    if not isinstance(v, dict):
        return v
    kind = v.get(GRAPH_MARKER)
    if kind is None:
        return {k: decode_graph_value(x) for k, x in v.items()}
    node_cls, rel_cls, path_cls = _value_classes()
    props = {k: decode_graph_value(x) for k, x in (v.get("properties") or {}).items()}
    if kind == "node":
        node = node_cls(props, list(v.get("labels") or []), v.get("id"))
        if v.get("omitted"):                      # ENC-TSK-T87-2A: the names the function left out, kept as a fact on the value
            try:
                node.omitted_properties = list(v["omitted"])
            except Exception:  # noqa: BLE001 - a layer class that takes no new attribute: the fact is dropped, the node is the same
                pass
        return node
    if kind == "relationship":
        return rel_cls(props, v.get("type"), v.get("start"), v.get("end"), v.get("id"))
    if kind == "path":
        nodes = [decode_graph_value(n) for n in v.get("nodes") or []]
        by_id = {n.id: n for n in nodes}
        rels = []
        for r in v.get("relationships") or []:
            rel = decode_graph_value(r)
            rel.start_node = by_id.get(rel.start_node, rel.start_node)
            rel.end_node = by_id.get(rel.end_node, rel.end_node)
            rels.append(rel)
        return path_cls(nodes, rels)
    raise GraphFunctionError(f"unknown graph value kind {kind!r}")


class _Counters:
    def __init__(self, raw: Optional[Dict[str, Any]]) -> None:
        raw = raw or {}
        for k in _COUNTER_KEYS:
            setattr(self, k, int(raw.get(k, 0) or 0))


class _ExecuteResult:
    """What FunctionEngine.execute returns: the rows and the write counters (read through getattr by the repository)."""

    def __init__(self, rows: List[Dict[str, Any]], counters: Optional[Dict[str, Any]], header: Optional[List[str]] = None) -> None:
        self.rows = rows
        self.counters = _Counters(counters)
        for k in _COUNTER_KEYS:
            setattr(self, k, getattr(self.counters, k))
        # The shape of falkordb-py's QueryResult, which io-kit's FalkorDBRepository reads (result_rows: header names, then
        # result_set as lists in header order): ENC-ISS-A35. ``rows`` stays the list of dicts the rest of this module uses.
        self.header = list(header) if header is not None else (list(rows[0].keys()) if rows else [])
        self.result_set = [[r.get(h) for h in self.header] for r in rows]


def _header_names(header: Any) -> List[str]:
    return [h[1] if isinstance(h, (list, tuple)) and len(h) > 1 else h for h in header or []]


def _decode_rows(body: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = body.get("rows") or []
    names = _header_names(body.get("header"))
    out: List[Dict[str, Any]] = []
    for row in rows:
        if isinstance(row, dict):
            out.append({k: decode_graph_value(v) for k, v in row.items()})
        else:
            out.append({n: decode_graph_value(v) for n, v in zip(names, row)})
    return out


class FunctionEngine:
    """The engine object io-kit's FalkorDBRepository runs over: every call is one invoke of the in-network graph function.
    No retry (a timed-out or failed call raises: a read is never repeated behind the caller's back), each call times out
    after ``call_timeout_s``. ``last_response_bytes`` is the size of the last reply."""

    def __init__(self, function_name: str, graph: str, *, client: Any = None, call_timeout_s: float = FUNCTION_CALL_TIMEOUT_S,
                 endpoint_url: Optional[str] = None) -> None:
        self.function_name = function_name
        self.graph = graph
        self.name = graph
        self._client = client
        self._timeout_s = float(call_timeout_s)
        self._endpoint_url = endpoint_url
        self._health: Optional[Dict[str, Any]] = None
        self._health_at = 0.0
        self._vector_indexes: Optional[Tuple[float, frozenset]] = None      # (monotonic read time, {(label, property)}) of CALL db.indexes()
        self._vector_indexes_lock = threading.Lock()
        self._omit_local = threading.local()
        self._heavy_local = threading.local()
        self.last_response_bytes = 0

    # -- transport --
    def _lambda(self) -> Any:
        if self._client is None:
            import boto3
            from botocore.config import Config

            kwargs: Dict[str, Any] = {"config": Config(retries={"total_max_attempts": 1}, read_timeout=max(self._timeout_s, 0.5),
                                                       connect_timeout=min(max(self._timeout_s, 0.5), 2.0))}
            if self._endpoint_url:
                kwargs["endpoint_url"] = self._endpoint_url
            self._client = boto3.client("lambda", **kwargs)
        return self._client

    def _invoke(self, op: str, **fields: Any) -> Dict[str, Any]:
        payload = json.dumps(dict(fields, op=op), default=str).encode()
        resp = self._lambda().invoke(FunctionName=self.function_name, InvocationType="RequestResponse", Payload=payload)
        raw = resp["Payload"].read() if hasattr(resp.get("Payload"), "read") else resp.get("Payload")
        raw = raw or b"{}"
        self.last_response_bytes = len(raw)
        if resp.get("FunctionError"):
            text = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
            if "payload size exceeded" in text.lower() or "response size" in text.lower():  # Lambda's own limit, not a name of ours
                raise GraphReplyTooLarge(f"graph function reply passed the invoke limit: {text[:200]}")
            if engine_busy(text):
                raise GraphEngineBusy(f"the engine refused the statement, its queue is full: {text[:200]}")
            if engine_time_limit(text):
                raise GraphQueryTimeLimit(f"the engine ended the statement at its time limit: {text[:200]}")
            raise GraphFunctionError(f"graph function error: {text[:300]}")
        body = json.loads(raw)
        if isinstance(body, dict) and body.get("error"):
            if body.get("error") == "reply_too_large":
                raise GraphReplyTooLarge(f"graph function reply too large ({body.get('bytes')} bytes); use a smaller page")
            if body.get("error") == HEAVY_BUSY_ERROR:
                raise GraphHeavyBusy("too many heavy graph queries are running; the statement was not run")
            if engine_busy(body.get("error")):
                raise GraphEngineBusy(f"the engine refused the statement, its queue is full: {str(body.get('error'))[:200]}")
            if engine_time_limit(body.get("error")):
                raise GraphQueryTimeLimit(f"the engine ended the statement at its time limit: {str(body.get('error'))[:200]}")
            raise GraphFunctionError(f"graph function error: {str(body.get('error'))[:300]} "
                                     f"(statement {body.get('failed_index')})" if "failed_index" in body else
                                     f"graph function error: {str(body.get('error'))[:300]}")
        return body if isinstance(body, dict) else {"rows": body}

    # -- the five engine methods --
    def execute(self, q: str, params: Optional[Dict[str, Any]] = None, *, read_only: bool = False,
                omit_properties: Optional[Iterable[str]] = None) -> _ExecuteResult:
        # An embedding assignment is stored as vecf32(...) on FalkorDB, as the dual-write replay does (a plain list is an ordinary array that
        # no vector index sees); every other statement is sent unchanged.
        # ENC-TSK-T87-2A: ``omit_properties`` (or the names of an enclosing ``omitting(...)`` of this thread) asks the function to leave those
        # properties out of the node values of the reply. The field is sent ONLY when names are given, so with none the request is byte for
        # byte what it was; a function that does not know the field ignores it and answers with the properties, which every caller copes with.
        fields: Dict[str, Any] = {}
        names = list(omit_properties) if omit_properties else list(getattr(self._omit_local, "names", ()) or ())
        if names:
            fields["omit_properties"] = names
        if getattr(self._heavy_local, "on", False):
            fields["heavy"] = True      # ENC-TSK-V41-0A; a function that does not know the field ignores it
        body = self._invoke("query", graph=self.graph, cypher=to_secondary_dialect(q), params=params or {}, read_only=bool(read_only), **fields)
        return _ExecuteResult(_decode_rows(body), body.get("counters"), _header_names(body.get("header")) or None)

    def query(self, q: str, params: Optional[Dict[str, Any]] = None, *, read_only: bool = False,
              omit_properties: Optional[Iterable[str]] = None) -> List[Dict[str, Any]]:
        return self.check_cap(self.execute(q, params, read_only=read_only, omit_properties=omit_properties).rows)

    @contextlib.contextmanager
    def omitting(self, *names: str):
        """Reads of THIS thread inside the block leave ``names`` out of their node values (see ``execute``). Only for reads whose caller
        never uses those properties."""
        before = getattr(self._omit_local, "names", ())
        self._omit_local.names = tuple(names)
        try:
            yield self
        finally:
            self._omit_local.names = before

    @contextlib.contextmanager
    def heavy(self, on: bool = True):
        """Queries of THIS thread inside the block are marked heavy (ENC-TSK-V41-0A): the function runs a bounded number of them at
        once and refuses the rest with GraphHeavyBusy. ``on`` False marks nothing."""
        before = getattr(self._heavy_local, "on", False)
        self._heavy_local.on = bool(on) or before
        try:
            yield self
        finally:
            self._heavy_local.on = before

    def check_cap(self, rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """``rows`` unchanged, or GraphResultCapReached when the count reaches the engine's RESULTSET_SIZE (the result may be cut).
        Every read path of this engine, and of a repository over it, goes through here."""
        cap = self.result_cap()
        if cap and len(rows) >= cap:
            raise GraphResultCapReached(f"a read returned {len(rows)} rows, the engine's RESULTSET_SIZE ({cap}): it may be cut")
        return rows

    def result_cap(self) -> Optional[int]:
        """RESULTSET_SIZE as the function reports it (health config); -1 or 0 = unlimited (None here). Unknown is NOT 'no
        check': when health gives no value the optional setting GRAPH_FUNCTION_RESULT_CAP, else the engine's own default
        10000, is checked against."""
        try:
            v = self.graph_config("RESULTSET_SIZE")
            if v is None:
                v = os.environ.get("GRAPH_FUNCTION_RESULT_CAP", DEFAULT_RESULT_CAP)
            v = int(v)
        except (TypeError, ValueError):
            v = DEFAULT_RESULT_CAP
        return v if v > 0 else None

    def transaction(self, statements: Iterable[Tuple[str, Dict[str, Any]]]) -> List[List[Dict[str, Any]]]:
        stmts = [{"query": to_secondary_dialect(q), "params": p or {}} for q, p in statements]
        if not stmts:
            return []
        body = self._invoke("transaction", graph=self.graph, statements=stmts)
        if body.get("failed_index") is not None:
            raise GraphFunctionError(f"graph function error in transaction statement {body.get('failed_index')}: "
                                     f"{str(body.get('error') or 'failed')[:300]}")
        results = body.get("results")
        if not isinstance(results, list) or len(results) != len(stmts):
            raise GraphFunctionError("graph function transaction reply does not hold one result per statement")
        out: List[List[Dict[str, Any]]] = []
        for i, r in enumerate(results):
            if isinstance(r, dict) and r.get("error"):  # the function reports the first failure and does not raise; so do we
                raise GraphFunctionError(f"graph function error in transaction statement {i}: {str(r['error'])[:300]}")
            out.append(_decode_rows(r) if isinstance(r, dict) else [{k: decode_graph_value(v) for k, v in row.items()} for row in r])
        return out

    def _health_body(self) -> Dict[str, Any]:
        """The function's health reply (module version, settings), kept per container for at most ENGINE_CACHE_TTL_S; a failed or
        refused read is never kept (ENC-TSK-T87-1S)."""
        if self._health is None or (time.monotonic() - self._health_at) >= ENGINE_CACHE_TTL_S:
            self._health = None
            body = self._invoke("health", graph=self.graph)
            self._health, self._health_at = body, time.monotonic()
        return self._health

    def module_version(self) -> Optional[int]:
        """The engine module's integer version (60003 for 6.0.3) as the function's health reports it; None when unknown."""
        v = self._health_body().get("module_version")
        try:
            return int(v) if v is not None else None
        except (TypeError, ValueError):
            return None

    def graph_config(self, name: str) -> Any:
        """A server setting from the function's health reply (config: RESULTSET_SIZE, TIMEOUT_DEFAULT); None when absent."""
        return (self._health_body().get("config") or {}).get(name)

    def ping(self) -> None:
        """One health call that proves the function answers. Its reply is kept as the health body (a ping every 60 s must not throw the
        module version away: the next vector query would read it again); a failed or refused ping keeps nothing."""
        self._health = None
        body = self._invoke("health", graph=self.graph)
        self._health, self._health_at = body, time.monotonic()

    def vector_index_pairs(self, *, force: bool = False) -> Tuple[frozenset, bool]:
        """(the (label, property) pairs that carry a vector index, True when this call read them) from ONE ``CALL db.indexes()`` per
        container, kept for at most ENGINE_CACHE_TTL_S (``force`` or ``forget_vector_indexes`` reads again). A failed or refused read
        keeps nothing and raises."""
        with self._vector_indexes_lock:                       # parallel label queries on a cold container share one read
            cached = self._vector_indexes
            if not force and cached is not None and (time.monotonic() - cached[0]) < ENGINE_CACHE_TTL_S:
                return cached[1], False
            self._vector_indexes = None
            rows = self.query("CALL db.indexes()", read_only=True)
            pairs = set()
            for r in rows:
                if "VECTOR" not in str(r).upper():
                    continue
                props = r.get("properties")
                for prop in (props if isinstance(props, (list, tuple)) else [props]):
                    pairs.add((str(r.get("label")), str(prop)))
            self._vector_indexes = (time.monotonic(), frozenset(pairs))
            return self._vector_indexes[1], True

    def forget_vector_indexes(self) -> None:
        self._vector_indexes = None

    def verify_connectivity(self) -> None:
        """Same name the callers use on a driver (the per-container liveness check): one op health call."""
        self.ping()

    def close(self) -> None:
        self._client = None


def _ident(name: str) -> str:
    if not _IDENT_RE.match(str(name)):
        raise ValueError(f"not a label or property name: {name!r}")
    return str(name)


def _result_cap_of(engine: Any) -> Optional[int]:
    cap = engine.result_cap() if hasattr(engine, "result_cap") else None
    return cap if cap and cap > 0 else None


def function_engine_stage() -> bool:
    """True only for GRAPH_ENGINE=falkordb with FALKORDB_FUNCTION_NAME set: the one condition under which a caller takes the
    function-backed engine (ENC-TSK-T87-0F). neo4j, dual-write and unset are False, so nothing changes for them."""
    return os.environ.get("GRAPH_ENGINE", "").strip().lower() == "falkordb" and bool(
        os.environ.get("FALKORDB_FUNCTION_NAME", "").strip())


def function_engine_of(repo: Any) -> Optional["FunctionEngine"]:
    """The FunctionEngine a repository runs over, or None (Neo4j family, direct FalkorDB connection, any other)."""
    eng = getattr(repo, "engine", None)
    return eng if isinstance(eng, FunctionEngine) else None


def paged_rows(engine: Any, query: str, params: Dict[str, Any], *, cursor_param: str, cursor_column: str, page_size: int,
               start: Any, deadline: Optional[float] = None, advance: Optional[Callable[[Any], Any]] = None) -> Iterable[List[Dict[str, Any]]]:
    """Yield the pages of a read whose statement orders by ``cursor_column`` and takes ``$cursor_param`` (rows strictly after
    it) and LIMIT ``page_size`` itself. ``start`` is required and must not be None (in Cypher ``x > null`` is null: no rows,
    and the read would end as if complete). The cursor column MUST be unique per row (for the edges of the projection load
    the edge id, not the source id): rows with the same value would be lost at a page border. Stops when a page is short;
    engine.query raises when a page reaches the engine's row cap (a page cut by the cap would look like the last page).
    A page that would start after ``deadline`` (perf_counter) raises GraphPageBudgetExceeded: a paged read is complete or
    it fails, never silently partial."""
    if start is None:
        raise ValueError("paged_rows needs a start value for the cursor (None would read no rows)")
    cursor = start
    while True:
        if deadline is not None and time.perf_counter() >= deadline:
            raise GraphPageBudgetExceeded("paged read ran out of time")
        rows = engine.query(query, dict(params, **{cursor_param: cursor}), read_only=True)
        if rows:
            yield rows
        if len(rows) < page_size:
            return
        cursor = rows[-1][cursor_column]
        if advance is not None:  # for a statement that reads ">= $cursor" (an engine id: "id(x) > negative" wraps on FalkorDB)
            cursor = advance(cursor)


# ENC-ISS-A36: the ORDER of cut and filter is the one of the Neo4j statement (Neo4jRepository.vector_neighbors): the index results are ordered by
# distance and cut at the nearest k FIRST, the node itself, nodes of other projects and superseded nodes taking their places, and only then do the
# project, superseded and self filters and the threshold apply. $fetch candidates (more than k) are asked of the index for recall (an approximate
# index returns fewer than it is asked for); the cut at $k is what makes the lists the same length as Neo4j's (a node's own entry takes one place:
# at most k - 1 neighbours).
NEIGHBORS_PAGE_QUERY = (
    "MATCH (n:{label} {{project_id: $pid}}) WHERE n.{prop} IS NOT NULL AND n.superseded_by IS NULL AND n.record_id > $after AND n.record_id <= $last "
    "WITH n "
    "CALL db.idx.vector.queryNodes('{label}', '{prop}', $fetch, n.{prop}) YIELD node AS m, score "
    "WITH n, m, score ORDER BY n.record_id, score ASC "
    "WITH n, collect({{b: m.record_id, s: 1.0 - score / 2.0, bts: m.created_at, p: m.project_id, u: m.superseded_by}})[0..$k] AS near "
    "UNWIND near AS h "
    "WITH n, h WHERE h.p = $pid AND h.u IS NULL AND h.b <> n.record_id AND h.s >= $thr "
    "RETURN n.record_id AS a, h.b AS b, h.s AS score, n.created_at AS a_ts, h.bts AS b_ts "
    "ORDER BY a, score DESC"
)
# one page of nodes per statement; the page's anchor ids come back through a_ts-free count query below
NEIGHBORS_CURSOR_QUERY = (
    "MATCH (n:{label} {{project_id: $pid}}) WHERE n.{prop} IS NOT NULL AND n.superseded_by IS NULL AND n.record_id > $after "
    "RETURN n.record_id AS rid ORDER BY rid LIMIT $page"
)


_KIT_SEAM_MISSING_LOGGED = False


def _kit_seam() -> Tuple[Callable[[str, Dict[str, Any]], Tuple[str, Dict[str, Any]]], Callable[[List[Dict[str, Any]]], List[Any]]]:
    """io-kit's ``prepare`` (refuses gds., fulltext and raw vector calls) and ``wrap_rows`` (Record values) when its layer is
    attached, else pass-throughs (tests and tools without the layer)."""
    global _KIT_SEAM_MISSING_LOGGED
    try:
        from iokit_graph.seam import prepare, wrap_rows  # type: ignore[import-not-found]
        return prepare, wrap_rows
    except ImportError:  # layer not attached (tests, tools); any other error of the layer's own import is raised, not hidden
        if not _KIT_SEAM_MISSING_LOGGED:
            _KIT_SEAM_MISSING_LOGGED = True
            logger.info("[INFO] iokit_graph.seam is not importable: statements are sent without the layer's refusals (gds, fulltext, raw vector calls) "
                        "and rows are not wrapped")
        return (lambda q, p: (q, p)), (lambda rows: rows)


class _FunctionSummary:
    """What ``consume()`` returns, as a Neo4j ResultSummary reads for the callers: ``counters.properties_set`` and the other four."""

    def __init__(self, counters: Any) -> None:
        self.counters = counters


class _FunctionResult:
    """The result of one statement run through a function-backed session: iterate, ``single``, ``data`` as io-kit's FalkorResult,
    and ``consume()`` with the statement's real write counters (io-kit's returns None)."""

    def __init__(self, rows: List[Any], counters: Any) -> None:
        self.rows = rows
        self._counters = counters

    def single(self, *args: Any, **kwargs: Any) -> Optional[Any]:
        return self.rows[0] if self.rows else None

    def data(self) -> List[Dict[str, Any]]:
        return [r.data() if hasattr(r, "data") else dict(r) for r in self.rows]

    def consume(self) -> _FunctionSummary:
        return _FunctionSummary(self._counters)

    def __iter__(self) -> Any:
        return iter(self.rows)


class _FunctionTx:
    """``run`` executes at once through the engine: the row-limit check applies and the write counters are kept."""

    def __init__(self, engine: "FunctionEngine", read_only: bool = False) -> None:
        self._engine = engine
        self._ro = read_only

    def run(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> _FunctionResult:
        params = dict(parameters or {})
        params.update(kwargs)
        prepare, wrap_rows = _kit_seam()
        q, params = prepare(str(query), params)
        res = self._engine.execute(q, params, read_only=self._ro)
        return _FunctionResult(wrap_rows(self._engine.check_cap(res.rows)), res.counters)


class _FunctionSession:
    def __init__(self, engine: "FunctionEngine") -> None:
        self._engine = engine

    def execute_write(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        return fn(_FunctionTx(self._engine), *args, **kwargs)

    def execute_read(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        return fn(_FunctionTx(self._engine, read_only=True), *args, **kwargs)

    def run(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> _FunctionResult:
        return _FunctionTx(self._engine).run(query, parameters, **kwargs)

    def close(self) -> None:
        return None

    def __enter__(self) -> "_FunctionSession":
        return self

    def __exit__(self, *exc: Any) -> None:
        return None


def vector_search_statement(label: str, prop: str, with_project: bool, exclude_superseded: bool, key_prop: str = "record_id") -> Tuple[str, Callable[[int], int]]:
    """The vector_search statement of the function engine (ENC-ISS-A36) and the number of candidates to ask for a given k. Parameters: $k, $fetch,
    $vec and, with a project, $pid. The index results are ordered by distance and cut at k FIRST, the filters apply after (Neo4j's order)."""
    where = []
    if with_project:
        where.append("node.project_id = $pid")
    if exclude_superseded:
        where.append("node.superseded_by IS NULL")
    flt = f" WHERE {' AND '.join(where)}" if where else ""
    filtered = with_project or exclude_superseded
    statement = (f"CALL db.idx.vector.queryNodes('{label}', '{prop}', $fetch, vecf32($vec)) YIELD node, score "
                 f"WITH node, score ORDER BY score ASC LIMIT $k "
                 f"WITH node, score{flt} RETURN node.{key_prop} AS rid, score AS dist, labels(node) AS labels")
    return statement, (lambda k: k if not filtered else min(k * 5 + 20, 1000))


class _FunctionRepositoryMixin:
    """Overrides for io-kit's FalkorDBRepository when its engine is a FunctionEngine. io-kit's own ``query``, ``query_one``
    and ``read`` read the engine's QueryResult by column and never reach the row-limit check, and its ``session().run(...)
    .consume()`` is None: here every statement goes through ``engine.execute`` + ``engine.check_cap`` (ENC-ISS-A35)."""

    def _run_rows(self, query: str, parameters: Optional[Dict[str, Any]], kwargs: Dict[str, Any], *, read_only: bool) -> List[Any]:
        params = dict(parameters or {})
        params.update(kwargs)
        prepare, wrap_rows = _kit_seam()
        q, params = prepare(str(query), params)
        self.flush()  # a read never overtakes the staged writes of this invocation
        return wrap_rows(self.engine.check_cap(self.engine.execute(q, params, read_only=read_only).rows))

    def query(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> List[Any]:
        return self._run_rows(query, parameters, kwargs, read_only=False)

    def query_one(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Optional[Any]:
        rows = self.query(query, parameters, **kwargs)
        return rows[0] if rows else None

    def read(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> List[Dict[str, Any]]:
        return [r.data() if hasattr(r, "data") else dict(r)
                for r in self._run_rows(query, parameters, kwargs, read_only=True)]

    def session(self, **kwargs: Any) -> Any:
        self.flush()
        wrap = getattr(self, "_wrap", None)
        s = _FunctionSession(self.engine)
        return wrap(s) if callable(wrap) else s

    def verify_connectivity(self) -> None:
        self.engine.ping()

    def close(self) -> None:
        """io-kit's close() drops the pooled connection through ``engine.db``, which a FunctionEngine does not have (it raised
        AttributeError, so a caller that closes in a finally block reported its own probe as failed: ENC-TSK-T87-1Y). Here: flush the
        staged writes, then release the engine (no connection to drop)."""
        try:
            self.flush()
        finally:
            self.engine.close()

    def health(self, timeout_s: Optional[float] = None) -> Dict[str, Any]:
        t0 = time.perf_counter()
        try:
            self.engine.ping()
            return {"engine": self.engine_name, "healthy": True, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1)}
        except Exception as exc:  # noqa: BLE001 - a probe reports, never raises
            return {"engine": self.engine_name, "healthy": False, "error": str(exc),
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1)}

    def _require_vector_index(self, label: str, prop: str) -> None:
        """ValueError for a (label, prop) pair with no vector index. The list of indexes is read once per container and kept for at most
        ENGINE_CACHE_TTL_S (io-kit's own check read it on every container's first query and then kept a hit for good); a pair that is not in
        the kept list makes ONE fresh read first, so an index created or rebuilt since is seen. A refused read raises GraphEngineBusy."""
        pairs, read_now = self.engine.vector_index_pairs()
        if (label, prop) not in pairs and not read_now:
            pairs, _ = self.engine.vector_index_pairs(force=True)
        if (label, prop) not in pairs:
            raise ValueError(f"no vector index on {label}.{prop}")

    def _function_vector_check(self) -> None:
        v = self.engine.module_version()
        if v is None or v < MIN_VECTOR_MODULE:
            raise UnsupportedOnEngine(f"vector queries need the FalkorDB graph module 6.0 or later; "
                                      f"this engine reports {v if v is not None else 'no readable version'}")

    def vector_search(self, label: str, prop: str, embedding: Any, k: int, *, project_id: Optional[str] = None,
                      exclude_superseded: bool = True) -> List[Any]:
        """The k nearest nodes of ``label`` by the cosine vector index: rows ``rid``, ``score`` (Neo4j scale, (1 + cos) / 2, best
        first) and ``labels``. ENC-ISS-A36: the ORDER of cut and filter is the Neo4j statement's (Neo4jRepository.vector_search): the
        index results are cut at the nearest k FIRST and the project and superseded filters apply after, so a list can hold fewer than
        k rows. io-kit's own method filtered k * 5 + 20 candidates first and cut after, which returned k rows where Neo4j returns fewer.
        More than k candidates are still asked of the index (for recall); the cut is what makes the lists the same."""
        self.require_vector_engine()
        label_i, prop_i, k = _ident(label), _ident(prop), int(k)
        self._require_vector_index(label_i, prop_i)
        if k < 1:
            return []
        statement, fetch = vector_search_statement(label_i, prop_i, project_id is not None, exclude_superseded, getattr(self, "key_prop", "record_id"))
        params: Dict[str, Any] = {"k": k, "fetch": fetch(k), "vec": [float(x) for x in embedding]}
        if project_id is not None:
            params["pid"] = project_id
        if hasattr(self, "flush"):
            self.flush()
        try:
            rows = self.engine.query(statement, params, read_only=True)
        except GraphEngineBusy:
            raise                                  # a full queue is not a missing index (ENC-TSK-T87-1S)
        except Exception as exc:  # noqa: BLE001
            if "index" in str(exc).lower():
                self.engine.forget_vector_indexes()  # the list may be stale (an index rebuilt): the next call reads it again
                raise ValueError(f"no vector index on {label_i}.{prop_i}: {exc}") from exc
            raise
        hits = sorted(({"rid": r["rid"], "score": 1.0 - float(r["dist"]) / 2.0, "labels": r["labels"]} for r in rows),
                      key=lambda h: -h["score"])
        _, wrap_rows = _kit_seam()
        return wrap_rows(hits)

    def vector_neighbors(self, label: str, prop: str, k: int, threshold: float, *, project_id: str,
                         deadline: Optional[float] = None, page_size: Optional[int] = None) -> List[Any]:
        """For every live node of ``label`` in ``project_id`` with a ``prop`` vector: its k nearest other live nodes of the
        same project with score >= threshold (score = 1 - cosine distance / 2, the Neo4j scale). Rows a, b, score, a_ts,
        b_ts. ONE statement per page of nodes: the vector index runs inside the engine per node, no embedding leaves it
        (io-kit 0.4.0 reads every embedding and runs one function call per node; that cannot work through the function).
        The index returns k * 5 + 20 (at most 1000) candidates per node for recall; they are ordered by distance and CUT at the nearest k
        first (the node itself, other projects and superseded nodes included), and only then filtered, as the Neo4j statement does
        (ENC-ISS-A36): a node's own entry takes one place, so a list holds at most k - 1 neighbours."""
        self._function_vector_check()
        label_i, prop_i, k = _ident(label), _ident(prop), int(k)
        if k < 1:
            return []
        if hasattr(self, "flush"):
            self.flush()
        cap = _result_cap_of(self.engine)
        try:
            default_page = int(os.environ.get("GRAPH_FUNCTION_PAGE_SIZE", FUNCTION_PAGE_SIZE))
        except ValueError:
            default_page = FUNCTION_PAGE_SIZE
        page = int(page_size or default_page)
        page = max(1, min(page, (cap - 1) // k)) if cap else max(1, page)  # a page of rows below the cap: a full cap is an error
        statement = NEIGHBORS_PAGE_QUERY.format(label=label_i, prop=prop_i)
        out: List[Dict[str, Any]] = []
        after = ""
        while True:
            if deadline is not None and time.perf_counter() >= deadline:
                raise GraphPageBudgetExceeded("vector_neighbors ran out of time; the pages read so far are not a result")
            # the page's last node id (the cursor) is needed even when no pair passes the threshold
            ids = self.engine.query(NEIGHBORS_CURSOR_QUERY.format(label=label_i, prop=prop_i),
                                    {"pid": project_id, "after": after, "page": page}, read_only=True)
            if not ids:
                break
            last = ids[-1]["rid"]
            # the pair statement takes the page's border, not a limit: a node written between the two reads cannot move it
            rows = self.engine.query(statement, {"pid": project_id, "after": after, "last": last, "fetch": min(k * 5 + 20, 1000),
                                                 "thr": float(threshold), "k": k}, read_only=True)
            for r in rows:
                out.append({"a": r["a"], "b": r["b"], "score": float(r["score"]), "a_ts": r.get("a_ts"), "b_ts": r.get("b_ts")})
            if len(ids) < page:
                break
            after = last
        try:
            from iokit_graph.seam import wrap_rows  # type: ignore[import-not-found]
            return wrap_rows(out)
        except Exception:  # noqa: BLE001
            return out


def function_engine_from_env(creds: Optional[Dict[str, str]] = None, *, client: Any = None) -> Optional[FunctionEngine]:
    """The function-backed engine the caller's settings name, or None (no function configured: the direct connection of the
    layer is used as before). Settings: FALKORDB_FUNCTION_NAME (the function), GRAPH_DUAL_WRITE_GRAPH or FALKORDB_GRAPH
    (the graph key), GRAPH_FUNCTION_CALL_TIMEOUT_S (optional, default 25)."""
    fn = (os.environ.get("FALKORDB_FUNCTION_NAME") or "").strip()
    graph = (os.environ.get("GRAPH_DUAL_WRITE_GRAPH") or os.environ.get("FALKORDB_GRAPH") or (creds or {}).get("FALKORDB_GRAPH") or "").strip()
    if not fn and not graph:
        return None
    if not fn:
        # a graph key alone is a valid setting for the kit's direct connection, but only together with its URL
        if (creds or {}).get("FALKORDB_URL") or os.environ.get("FALKORDB_URL"):
            return None
        raise GraphEngineUnavailable("a graph key is set without FALKORDB_FUNCTION_NAME and without FALKORDB_URL: "
                                     "neither the function nor the direct connection can be used")
    if not graph:  # a function name without a graph key is a wrong setting, never a silent fall back
        raise GraphEngineUnavailable("function-backed engine: GRAPH_DUAL_WRITE_GRAPH (or FALKORDB_GRAPH) is not set")
    try:
        timeout = float(os.environ.get("GRAPH_FUNCTION_CALL_TIMEOUT_S", FUNCTION_CALL_TIMEOUT_S))
    except ValueError:
        timeout = FUNCTION_CALL_TIMEOUT_S
    return FunctionEngine(fn, graph, client=client, call_timeout_s=timeout)


def _with_function_overrides(repo: Any) -> Any:
    """Give the layer's repository (over a FunctionEngine) the function overrides, in place (same object, new class)."""
    cls = type(repo)
    if not issubclass(cls, _FunctionRepositoryMixin):
        repo.__class__ = type(f"Function{cls.__name__}", (_FunctionRepositoryMixin, cls), {})
    return repo


class _RecordingTx:
    """Transaction proxy that records every ``run`` while passing it through unchanged."""

    def __init__(self, tx: Any, sink: List[Tuple[str, Dict[str, Any]]]) -> None:
        self._tx = tx
        self._buf = sink

    def run(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Any:
        params = dict(parameters or {})
        params.update(kwargs)
        self._buf.append((str(query), params))
        return self._tx.run(query, parameters, **kwargs) if parameters is not None else self._tx.run(query, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._tx, name)


class _RecordingSession:
    """Session wrapper: each ``execute_write`` that commits on the primary has its statements replayed
    on the secondary afterwards. Reads, and a write that raises, are not replayed."""

    def __init__(self, inner: Any, replay: Callable[[Statements, str], None]) -> None:
        self._ctx = inner
        self._s = inner
        self._replay = replay

    def __enter__(self) -> "_RecordingSession":
        self._s = self._ctx.__enter__()  # the object the context manager hands out is the live session
        return self

    def __exit__(self, *exc: Any) -> Any:
        return self._ctx.__exit__(*exc)

    def execute_write(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        captured: Statements = []

        def _wrapped(tx: Any, *a: Any, **k: Any) -> Any:
            captured.clear()  # the driver may retry the function; keep only the attempt that committed
            return fn(_RecordingTx(tx, captured), *a, **k)

        result = self._s.execute_write(_wrapped, *args, **kwargs)
        if captured:
            self._replay(list(captured), "session write")
        return result

    def __getattr__(self, name: str) -> Any:
        return getattr(self._s, name)


class DualWriteNeo4jRepository(Neo4jRepository):
    """Neo4j primary plus a best-effort secondary. Staged records replay after the batch commit;
    direct-session writes (typed relationship records and their archive deletes, recipe records,
    agent nodes, the unbatched path) replay after each committed ``execute_write``.

    Time bound, stated exactly: one time budget (``wait_s``) covers every secondary call of this
    repository's invocation. The sink gets the remaining budget as a deadline and stops before the
    next statement once it has passed; a record cut off midway is marked failed. The worst case
    added to an invocation is therefore ``wait_s`` plus ONE statement call (at most the sink's
    connect timeout plus its read timeout), not ``wait_s``. The sink never retries."""

    def __init__(self, driver: Any, *, secondary_sink: Optional[Callable[..., None]] = None,
                 on_secondary: Callable[[List[SecondaryOutcome]], None] = lambda outs: None,
                 wait_s: float = 2.0, time_left_ms: Optional[Callable[[], float]] = None, **kwargs: Any) -> None:
        super().__init__(driver, **kwargs)
        self._sink = secondary_sink
        self._on_secondary = on_secondary
        self._wait_s = float(wait_s)
        self._spent = 0.0
        # ENC-TSK-T85-0R: the time the invocation has left (Lambda context.get_remaining_time_in_millis). Before every sink call it is
        # compared with the worst case of the secondary (budget + one call of read timeout + connect, 2*wait + 2 s) plus a margin of
        # 3 s; with less left the secondary is skipped, so a slow primary run can never run out of time because of the second engine.
        self._time_left_ms = time_left_ms
        self.secondary_guard_ms = (2.0 * self._wait_s + 2.0 + SECONDARY_TIME_MARGIN_S) * 1000.0
        self.secondary_outcomes: List[SecondaryOutcome] = []

    # ---- budget ------------------------------------------------------------------------
    def _call_sink(self, statements: Statements) -> Tuple[bool, Optional[str], float]:
        if self._spent >= self._wait_s:
            return False, "secondary wait exceeded", 0.0
        if self._time_left_ms is not None:
            try:
                left = float(self._time_left_ms())
            except Exception:  # noqa: BLE001 - a context that cannot say how much is left must not stop the primary
                left = None
            if left is not None and left < self.secondary_guard_ms:
                return False, SKIPPED_NO_TIME, 0.0
        t0 = time.perf_counter()
        try:
            self._sink(statements, t0 + (self._wait_s - self._spent))  # type: ignore[misc]
            ok, err = True, None
        except Exception as exc:  # noqa: BLE001
            ok, err = False, str(exc)[:300]
        elapsed = time.perf_counter() - t0
        self._spent += elapsed
        return ok, err, elapsed * 1000.0

    def _publish(self, outcomes: List[SecondaryOutcome]) -> None:
        self.secondary_outcomes.extend(outcomes)
        try:
            self._on_secondary(outcomes)
        except Exception:  # noqa: BLE001
            logger.exception("[ERROR] dual-write secondary marker callback failed")

    # ---- staged records ----------------------------------------------------------------
    def flush(self) -> None:
        records = list(self._pending)
        super().flush()
        if not records or self._sink is None:
            return
        try:
            outcomes: List[SecondaryOutcome] = []
            for rec in (r for r in records if r.error is None):
                ok, err, ms = self._call_sink([(st.query, st.params) for st in rec.statements])
                if not ok:
                    logger.warning("[WARNING] dual-write secondary failed for %s: %s", rec.key, err)
                outcomes.append(SecondaryOutcome(rec, ok, err, ms, "staged record"))
            self._publish(outcomes)
        except Exception:  # noqa: BLE001 - nothing on the secondary may reach the primary outcome
            logger.exception("[ERROR] dual-write secondary replay failed unexpectedly")

    # ---- direct-session writes ---------------------------------------------------------
    def session(self, **kwargs: Any) -> Any:
        inner = super().session(**kwargs)
        if self._sink is None:
            return inner
        return _RecordingSession(inner, self._replay_session)

    def _replay_session(self, statements: Statements, what: str) -> None:
        try:
            ok, err, ms = self._call_sink(statements)
            if not ok:
                logger.error("[ERROR] dual-write secondary failed for a %s (%d statements); the engines "
                             "diverge until it is replayed: %s", what, len(statements), err)
            self._publish([SecondaryOutcome(None, ok, err, ms, what)])
        except Exception:  # noqa: BLE001
            logger.exception("[ERROR] dual-write secondary replay failed unexpectedly")


def _neo4j_repo(handle: Any, repo_options: Dict[str, Any], stage: Optional[str] = None) -> Neo4jRepository:
    """Neo4j repository, dual-writing when the stage is dual-write or GRAPH_DUAL_WRITE=on and a sink is configured."""
    on_secondary = repo_options.pop("on_secondary", None)
    sink = repo_options.pop("secondary_sink", None)
    time_left_ms = repo_options.pop("time_left_ms", None)  # only the dual-write repository uses it
    if dual_write_enabled(stage):
        sink = sink or sink_from_env()
        if sink is not None:
            extra: Dict[str, Any] = {}
            if on_secondary is not None:
                extra["on_secondary"] = on_secondary
            if time_left_ms is not None:
                extra["time_left_ms"] = time_left_ms
            return DualWriteNeo4jRepository(handle, secondary_sink=sink,
                                            wait_s=float(os.environ.get("GRAPH_DUAL_WRITE_WAIT_S", "2.0")),
                                            **extra, **repo_options)
        logger.warning("[WARNING] dual-write is on but no secondary function and graph are configured "
                       "(FALKORDB_FUNCTION_NAME or GRAPH_DUAL_WRITE_FUNCTION, and GRAPH_DUAL_WRITE_GRAPH); it is off")
    return Neo4jRepository(handle, **repo_options)


# ---------------------------------------------------------------------------------------
# Adapter factory (ENC-TSK-T83-0A). Every Lambda and tool opens its graph handle here; no
# other module imports a graph driver. GRAPH_ENGINE selects the adapter (default neo4j).
# ---------------------------------------------------------------------------------------
class GraphEngineUnavailable(RuntimeError):
    """The requested engine has no adapter in this package."""


def _falkordb_layer() -> Any:
    try:
        import falkordb_graph_adapter as _layer  # type: ignore[import-not-found]
    except ImportError as exc:
        raise GraphEngineUnavailable("falkordb adapter layer (DVP-TSK-M98) is not attached") from exc
    return _layer


def _falkordb_adapter_factory() -> Callable[..., GraphRepository]:
    """Slot for the FalkorDB adapter. It arrives as a shared Lambda layer built by io-kit's CI
    (DVP-TSK-M98); until that layer is attached the import fails and the engine is refused."""
    try:
        from falkordb_graph_adapter import open_repository as _open  # type: ignore[import-not-found]
    except ImportError as exc:
        raise GraphEngineUnavailable("falkordb adapter layer (DVP-TSK-M98) is not attached") from exc
    return _open


def as_repository(handle: Any) -> GraphRepository:
    """``handle`` itself when it already is a repository, else a repository bound to it."""
    if isinstance(handle, GraphRepository):
        return handle
    if _is_kit_repository(handle):
        # io-kit's FalkorDBRepository is not a subclass of GraphRepository: wrapping it again made the repository the engine of a
        # second repository (ENC-ISS-A35). It is returned as it is, with the function overrides when it runs over a FunctionEngine.
        return _with_function_overrides(handle) if isinstance(getattr(handle, "engine", None), FunctionEngine) else handle
    return bind_repository(handle)


def _is_kit_repository(handle: Any) -> bool:
    """True for an object that already is a repository (session, flush, query_one, an engine_name) though not a GraphRepository:
    io-kit's FalkorDBRepository. Read from the class, so a mock or a driver, whose attributes appear on the instance, is not one."""
    cls = type(handle)
    return (not isinstance(handle, FunctionEngine)
            and all(callable(getattr(cls, n, None)) for n in ("session", "flush", "query_one"))
            and isinstance(getattr(cls, "engine_name", None), str))

def bind_repository(handle: Any, *, engine: Optional[str] = None, **repo_options: Any) -> GraphRepository:
    """Wrap an engine handle (the per-container object ``open_repository(...).driver`` returned)
    in a per-invocation repository carrying that invocation's session wrapper, commit hook and
    batching switch. Call sites never name a concrete repository class."""
    import os

    which = (engine or os.environ.get("GRAPH_ENGINE") or "neo4j").strip().lower()
    if which in NEO4J_FAMILY:
        return _neo4j_repo(handle, repo_options, which)
    if which == "falkordb":
        repo_options.pop("on_secondary", None)
        repo_options.pop("time_left_ms", None)
        repo = _falkordb_layer().bind_repository(handle, engine=engine, **repo_options)
        return _with_function_overrides(repo) if isinstance(handle, FunctionEngine) else repo
    raise GraphEngineUnavailable(f"no repository binding for engine {which!r}")


def require_driver(engine: Optional[str] = None) -> None:
    """Raise ImportError when the engine's driver package is missing (callers keep their own
    "driver not installed" log line and fallback)."""
    import os

    if (engine or os.environ.get("GRAPH_ENGINE") or "neo4j").strip().lower() in NEO4J_FAMILY:
        import neo4j  # noqa: F401


def open_repository(creds: Dict[str, str], *, engine: Optional[str] = None,
                    driver_options: Optional[Dict[str, Any]] = None,
                    **repo_options: Any) -> GraphRepository:
    """Open the graph repository for ``engine`` (arg, else $GRAPH_ENGINE, else ``neo4j``).

    ``creds`` is the secret payload (NEO4J_URI / NEO4J_USERNAME / NEO4J_PASSWORD).
    ``driver_options`` pass through to the engine driver unchanged, so each caller keeps its
    existing pool and timeout tuning. ``repo_options`` go to the repository constructor.
    """
    import os

    which = (engine or os.environ.get("GRAPH_ENGINE") or "neo4j").strip().lower()
    if which in NEO4J_FAMILY:
        from neo4j import GraphDatabase  # lazy: tests and non-graph paths need no driver package

        driver = GraphDatabase.driver(
            creds["NEO4J_URI"],
            auth=(creds.get("NEO4J_USERNAME", "neo4j"), creds["NEO4J_PASSWORD"]),
            **(driver_options or {}),
        )
        return _neo4j_repo(driver, repo_options, which)
    if which == "falkordb":
        repo_options.pop("on_secondary", None)
        repo_options.pop("time_left_ms", None)
        fe = function_engine_from_env(creds)
        if fe is not None:  # ENC-TSK-T87-0F: the caller's settings name the in-network function: no direct connection
            repo = _falkordb_layer().bind_repository(fe, engine=engine, **repo_options)
            return _with_function_overrides(repo)
        return _falkordb_layer().open_repository(creds, engine=engine, driver_options=driver_options,
                                                 **repo_options)
    raise GraphEngineUnavailable(f"unknown graph engine {which!r}")
