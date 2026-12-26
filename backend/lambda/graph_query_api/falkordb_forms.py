"""FalkorDB forms of two graph_query_api statements (ENC-TSK-T85-0L, ENC-TSK-T85-0I). Stdlib only, so the plane script
(infrastructure/graph-plane/graph_plane_ops.py) can load this file and run the SAME text against FalkorDB.

With the engine at neo4j nothing here is used: the pre-seam statements stay in lambda_function.py and
flow_weight_refresh.py byte for byte (the no-op snapshot test pins them).

Neighbours. The pre-seam statement binds the relationship list ``r`` of a variable-length pattern and uses size(r) and a
comprehension over r. FalkorDB rejected it (statement run 51556532668: Type mismatch, expected List, String, or Null but
was Path). This form names the path instead: relationships(p) and length(p). Same rows (one per neighbour: the neighbour,
the start, up to 8 path variants, each a list of {type, start, end}), same order rule (nearest first: ORDER BY the shortest
path length), same cap (LIMIT $limit applies to neighbours, not path rows), same direction and type and weight filters.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

# Watermark: no datetime() (unknown to FalkorDB); the value is the epoch-ms the caller already holds. Parameters only.
WATERMARK_FALKORDB_SET = ("SET m.last_watermark_epoch_ms = $epoch_ms, "
                          "m.last_refresh = $epoch_ms")


def neighbors_cypher(left: str, right: str, type_union: Optional[str], depth: int,
                     min_weight: Optional[float] = None, returns: str = "neighbor, start, path_lists") -> str:
    pattern = f"[:{type_union}*1..{depth}]" if type_union else f"[*1..{depth}]"
    weight_filter = ""
    if min_weight:
        weight_filter = f"AND ALL(rel IN relationships(p) WHERE COALESCE(rel.weight, 1.0) >= {float(min_weight)}) "
    return (
        f"MATCH p = (start){left}{pattern}{right}(neighbor) "
        f"WHERE start.record_id = $record_id AND start.project_id = $project_id "
        f"{weight_filter}"
        "WITH start, neighbor, collect("
        "[rel IN relationships(p) | {type: type(rel), start: startNode(rel).record_id, end: endNode(rel).record_id}]"
        ")[..8] AS path_lists, min(length(p)) AS dist "
        "ORDER BY dist ASC "
        f"RETURN {returns} "
        "LIMIT $limit"
    )


# Flow weights (ENC-TSK-T85-0K). The pre-seam statements match relationships by elementId(r), which FalkorDB does not have; these
# forms match the stable triple "source|TYPE|target" that the pathway telemetry already carries. Parameters only.
REINFORCEMENT_TRIPLES_CYPHER = (
    "UNWIND $rows AS row "
    "MATCH (a {record_id: row.src})-[r]->(b {record_id: row.dst}) WHERE type(r) = row.rtype "
    "WITH DISTINCT r, row "
    "SET r.flow_weight = coalesce(r.flow_weight, $default) "
    "  + $delta * row.flow - $mu * coalesce(r.flow_weight, $default)"
)


def decay_cypher(edge_union: str) -> str:
    """Decay every eligible edge NOT touched this cycle; $touched holds the triples reinforced in the same cycle."""
    return (
        f"MATCH (s)-[r:{edge_union}]->(d) "
        "WHERE NOT (s.record_id + '|' + type(r) + '|' + d.record_id) IN $touched "
        "WITH DISTINCT r "
        "SET r.flow_weight = coalesce(r.flow_weight, $default) * (1 - $mu)"
    )


# ENC-TSK-T85-0K: repeat-safe flow-weight writes. Every refresh cycle has a deterministic id ($cycle); a write stamps each edge it
# changes with r.flow_cycle = $cycle and only touches an edge whose stamp is another cycle. Running the same statement again
# (a retry, a timeout whose effect is unknown, the dual-write replay) therefore changes nothing: reinforcement cannot add twice,
# decay cannot multiply twice. The same text runs on both engines (parameters only, no elementId, no datetime()).
REINFORCEMENT_STAMPED_CYPHER = (
    "UNWIND $rows AS row "
    "MATCH (a {record_id: row.src})-[r]->(b {record_id: row.dst}) "
    "WHERE type(r) = row.rtype AND coalesce(r.flow_cycle, '') <> $cycle "
    "WITH DISTINCT r, row "
    "SET r.flow_weight = coalesce(r.flow_weight, $default) "
    "  + $delta * row.flow - $mu * coalesce(r.flow_weight, $default), "
    "r.flow_cycle = $cycle"
)


# ENC-TSK-T85-1A (ENC-ISS-A34): a Project node has project_id and no record_id, so a BELONGS_TO row's dst is a project_id and
# BELONGS_TO rows have their own statement. The relationship type alone decides which statement a row goes to.
BELONGS_TO_STAMPED_CYPHER = (
    "UNWIND $rows AS row "
    "MATCH (a {record_id: row.src})-[r:BELONGS_TO]->(p:Project {project_id: row.dst}) "
    "WHERE coalesce(r.flow_cycle, '') <> $cycle "
    "WITH DISTINCT r, row "
    "SET r.flow_weight = coalesce(r.flow_weight, $default) "
    "  + $delta * row.flow - $mu * coalesce(r.flow_weight, $default), "
    "r.flow_cycle = $cycle"
)


# ENC-TSK-T85-1B: without a label on the source end every row scans the whole graph (about 79 ms a row on FalkorDB, and the engine
# ends a statement at 10 s). The two texts above stay for rows whose id names no label below; the functions add the label, which
# the record_id index of that label serves. The labels are a fixed list, never data. The package of this function cannot import
# graph_sync's lambda_function, which owns ID_PREFIX_TO_LABEL, so these entries are held to it by a unit test.
REINFORCEMENT_LABELS = {
    "TSK": "Task",
    "ISS": "Issue",
    "FTR": "Feature",
    "PLN": "Plan",
    "LSN": "Lesson",
    "DOC": "Document",
}


def record_label(record_id: str) -> str:
    """The label a record id names ('' when none of REINFORCEMENT_LABELS): 'DOC-...' or '<PROJ>-<TYPE>-...'."""
    parts = str(record_id or "").split("-")
    if parts[0].upper() == "DOC":
        return REINFORCEMENT_LABELS["DOC"]
    return REINFORCEMENT_LABELS.get(parts[1].upper(), "") if len(parts) > 1 else ""


def _check_label(label: str) -> None:
    if label not in REINFORCEMENT_LABELS.values():
        raise ValueError(f"not a reinforcement label: {label!r}")


def reinforcement_stamped_cypher(label: str) -> str:
    """REINFORCEMENT_STAMPED_CYPHER with the source end found by label; the target end is filtered."""
    if not label:
        return REINFORCEMENT_STAMPED_CYPHER
    _check_label(label)
    return (
        "UNWIND $rows AS row "
        f"MATCH (a:{label} {{record_id: row.src}})-[r]->(b) "
        "WHERE b.record_id = row.dst AND type(r) = row.rtype AND coalesce(r.flow_cycle, '') <> $cycle "
        "WITH DISTINCT r, row "
        "SET r.flow_weight = coalesce(r.flow_weight, $default) "
        "  + $delta * row.flow - $mu * coalesce(r.flow_weight, $default), "
        "r.flow_cycle = $cycle"
    )


def belongs_to_stamped_cypher(label: str) -> str:
    """BELONGS_TO_STAMPED_CYPHER with the source end found by label."""
    if not label:
        return BELONGS_TO_STAMPED_CYPHER
    _check_label(label)
    return BELONGS_TO_STAMPED_CYPHER.replace("(a {record_id: row.src})", f"(a:{label} {{record_id: row.src}})")


def decay_stamped_cypher(edge_type: str) -> str:
    """Decay every edge of ONE type not stamped with this cycle (the reinforced ones are stamped, so no touched list)."""
    return (
        f"MATCH (s)-[r:{edge_type}]->(d) "
        "WHERE coalesce(r.flow_cycle, '') <> $cycle "
        "WITH DISTINCT r "
        "SET r.flow_weight = coalesce(r.flow_weight, $default) * (1 - $mu), r.flow_cycle = $cycle"
    )


# The cycle in flight, written before the first flow-weight write and cleared (0) after the watermark moved. A cycle that did not
# finish is replayed with the SAME telemetry objects and the SAME id, never with a larger set (which would count hits twice).
PENDING_CYCLE_SET = "SET m.pending_cycle_epoch_ms = $pending_ms"
PENDING_CYCLE_READ = "RETURN m.pending_cycle_epoch_ms AS pending"

# Neo4j only (dual-write): the telemetry edge id of a Neo4j-engine reader is an elementId; resolve it to the triple before the write.
ELEMENT_ID_TO_TRIPLE_CYPHER = (
    "MATCH (a)-[r]->(b) WHERE elementId(r) IN $ids "
    "RETURN elementId(r) AS id, coalesce(a.record_id, a.project_id) AS src, type(r) AS rtype, "
    "coalesce(b.record_id, b.project_id) AS dst"
)


Edge = Tuple[str, str, str]  # (type, start record_id, end record_id)


def reference_neighbors(edges: List[Edge], start: str, depth: int, direction: str = "both",
                        types: Optional[List[str]] = None) -> Dict[str, Dict[str, Any]]:
    """The semantics both forms must give, by plain enumeration: trails (no relationship used twice) of 1..depth hops from
    ``start``; per neighbour the shortest length and every path variant as a tuple of (type, start, end)."""
    out: Dict[str, Dict[str, Any]] = {}

    def steps(node: str):
        for i, (t, s, e) in enumerate(edges):
            if types and t not in types:
                continue
            if s == node and direction in ("both", "outgoing"):
                yield i, e, (t, s, e)
            if e == node and direction in ("both", "incoming"):
                yield i, s, (t, s, e)

    def walk(node: str, used: Tuple[int, ...], path: Tuple[Edge, ...]) -> None:
        if len(path) >= depth:
            return
        for i, nxt, edge in steps(node):
            if i in used:
                continue
            p = path + (edge,)
            rec = out.setdefault(nxt, {"dist": len(p), "paths": set()})
            rec["dist"] = min(rec["dist"], len(p))
            rec["paths"].add(p)
            walk(nxt, used + (i,), p)

    walk(start, (), ())
    return out


# ENC-TSK-T87-0P: whole-node reads on the function engine. A node of a function reply carries its 256-float embedding, so the traversal
# and the keyword search read engine ids first and the nodes in chunks (graph_query_api/lambda_function.py). The texts are here so the
# plane's statement run executes the SAME text the reader sends. The Neo4j statements are untouched in lambda_function.py.
# ENC-TSK-T87-1G: FalkorDB does not multiply parallel edges when the relationship is not named in the pattern (a limitation its documentation lists),
# Neo4j does. The seed of the giant-component sample counts a node's relationships, so on FalkorDB the relationship is named and counted. The Neo4j text
# (seed_cypher in lambda_function.py) is unchanged. A test pins this text against the plane's read-compare form for R05.
LAPLACIAN_SEED_CYPHER = (
    "MATCH (n)-[r]-(m) "
    "WHERE n.project_id = $project_id AND m.project_id = $project_id "
    "AND coalesce(n.is_placeholder, false) = false "
    "AND coalesce(m.is_placeholder, false) = false "
    "AND n.record_id IS NOT NULL "
    "RETURN n.record_id AS seed, count(r) AS d ORDER BY d DESC, seed LIMIT 1"
)

NODES_BY_ENGINE_IDS_CYPHER = "MATCH (n) WHERE id(n) IN $ids RETURN id(n) AS nid, n"

_TRAVERSAL_TAIL = "RETURN DISTINCT n"
_KEYWORD_TAIL = "RETURN DISTINCT n, collect(DISTINCT neighbor) AS neighbors "


def traversal_ids_cypher(cypher: str, limited: bool = True) -> str:
    """The traversal statement of the Neo4j path (ends in 'RETURN DISTINCT n') as the walk that returns engine ids."""
    if not cypher.endswith(_TRAVERSAL_TAIL):
        raise ValueError("not a traversal statement")
    return cypher[: -len(_TRAVERSAL_TAIL)] + "RETURN DISTINCT id(n) AS nid" + (" LIMIT $limit" if limited else "")


def keyword_ids_cypher(cypher: str) -> str:
    """The keyword statement of the Neo4j path as the one that returns the engine ids of a match and of its neighbours."""
    if _KEYWORD_TAIL not in cypher:
        raise ValueError("not a keyword statement")
    return cypher.replace(_KEYWORD_TAIL, "RETURN DISTINCT id(n) AS nid, collect(DISTINCT id(neighbor)) AS nbrs ")

# Tried, not used by the reader: the same nodes with the vector left out by a map projection. FalkorDB's documentation shows the syntax
# only in passing (toJSON(node {.prop})), so the plane's statement run measures it as an INFORMATIVE check.
NODES_BY_ENGINE_IDS_NO_VECTOR_CYPHER = ("MATCH (n) WHERE id(n) IN $ids RETURN id(n) AS nid, labels(n) AS labels, "
                                        "n {.*, embedding: null} AS p")


# ---------------------------------------------------------------------------------------------------------------------------------------------
# ENC-TSK-T87-1W: the weighted walk of the cypher-fallback graph signal (lambda_function._hybrid_graph_ranks_cypher_fallback), two spellings.
#
# walk_present_cypher is the statement the function sends today (one variable-length match; every path is built as an object and reduced over
# relationships(path)); it is here only so that the plane's check can send the SAME text (a test pins it to the function's own text). The function
# does not use it.
#
# walk_fixed_cypher(length) is one FIXED-length pattern per hop: (anchor)-[e1]-(n1)-[e2]-(neighbor) and so on. A relationship is used at most once
# inside one pattern, which is the rule of the variable-length match (written out in the statement as id() <> id() for every pair, because the
# engine's documentation does not promise it for fixed patterns), so the sums are the same by construction: per endpoint record id the sum over
# the trails of that length of (sum of type weight x flow weight) x decay ^ length. The function adds the hops, sorts, and cuts at the limit. Nothing
# uses it unless GRAPH_WALK_FIXED is set; whether the engine gives the same numbers, and faster, is what the plane's walk check reads on gamma.
# ---------------------------------------------------------------------------------------------------------------------------------------------
WALK_EDGE_WEIGHTS = {
    "IMPLEMENTS": 1.00, "ADDRESSES": 0.90, "INVESTIGATES": 0.85, "INVESTIGATED_BY": 0.85, "RELATED_TO": 0.75, "LEARNED_FROM": 0.70,
    "HANDS_OFF": 0.65, "CHILD_OF": 0.60, "PLAN_CONTAINS": 0.55, "TRACKS_WAVE_OF": 0.50, "HAS_WAVE_DOC": 0.50, "BELONGS_TO": 0.30,
}
WALK_DEFAULT_WEIGHT = 0.40
WALK_FLOW_PROPERTY = "flow_weight"
WALK_DECAY = 0.85
WALK_MAX_HOPS = 3
WALK_HUB_HOPS = 2
WALK_HUB_DEGREE = 150
_WALK_WHERE = ("WHERE anchor.record_id = $rid AND anchor.project_id = $project_id "
               "AND neighbor.project_id = $project_id AND neighbor.record_id <> $rid ")


def _walk_union() -> str:
    return "|".join(WALK_EDGE_WEIGHTS.keys())


def _walk_case(rel: str) -> str:
    parts = " ".join(f"WHEN '{t}' THEN {w}" for t, w in WALK_EDGE_WEIGHTS.items())
    return f"CASE type({rel}) {parts} ELSE {WALK_DEFAULT_WEIGHT} END"


def walk_present_cypher(max_hops: int) -> str:
    """Byte for byte the statement _hybrid_graph_ranks_cypher_fallback builds (the function's own text is pinned to this by a test)."""
    return (
        f"MATCH path = (anchor)-[:{_walk_union()}*1..{int(max_hops)}]-(neighbor) "
        f"WHERE anchor.record_id = $rid AND anchor.project_id = $project_id "
        f"AND neighbor.project_id = $project_id "
        f"AND neighbor.record_id <> $rid "
        f"WITH neighbor, path, "
        f"  reduce(s = 0.0, rel IN relationships(path) | "
        f"    s + ({_walk_case('rel')}) * coalesce(rel.{WALK_FLOW_PROPERTY}, 1.0)) "
        f"  * ({WALK_DECAY} ^ length(path)) AS path_score "
        f"WITH neighbor.record_id AS rid, sum(path_score) AS score "
        f"RETURN rid, score ORDER BY score DESC LIMIT $limit"
    )


def walk_fixed_cypher(length: int) -> str:
    """The sums of the trails of exactly ``length`` relationships (1 to 3), one row per endpoint record id: rid, score. No limit and no order: the
    caller adds the hops and cuts. Parameters: $rid, $project_id."""
    n = int(length)
    if n < 1 or n > 3:
        raise ValueError("the walk has 1 to 3 hops")
    union = _walk_union()
    pattern = "(anchor)" + "".join(f"-[e{i}:{union}]-" + (f"(n{i})" if i < n else "(neighbor)") for i in range(1, n + 1))
    total = " + ".join(f"({_walk_case(f'e{i}')}) * coalesce(e{i}.{WALK_FLOW_PROPERTY}, 1.0)" for i in range(1, n + 1))
    # FalkorDB's documentation does not say that a relationship is used at most once inside a FIXED pattern whose relationships are named (it
    # says it for the variable-length match the present statement uses), so the rule is written out: every pair of the relationships differs.
    pairs = [f"id(e{i}) <> id(e{j})" for i in range(1, n + 1) for j in range(i + 1, n + 1)]
    guard = (" AND " + " AND ".join(pairs)) if pairs else ""
    where = _WALK_WHERE.rstrip() + guard + " "
    return f"MATCH {pattern} {where}RETURN neighbor.record_id AS rid, sum(({total}) * ({WALK_DECAY} ^ {n})) AS score"
