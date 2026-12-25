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


# ENC-TSK-T85-1A (ENC-ISS-A34): a Project node has project_id and no record_id, so a BELONGS_TO row's dst is a project_id. Both
# ends are labelled so each is an index lookup. The label comes from the source id (the same codes graph_sync labels nodes by).
LABEL_BY_ID_CODE = {
    "TSK": "Task", "ISS": "Issue", "FTR": "Feature", "PLN": "Plan", "LSN": "Lesson", "DOC": "Document", "GEN": "Generation",
    "REC": "Recipe", "RUN": "RecipeRun", "DPL": "DeploymentDecision", "SES": "AgentSession", "AGT": "AgentIdentity",
}


def record_label(record_id: str) -> str:
    """The node label of a record id, or "" where the id does not name one."""
    parts = str(record_id or "").split("-")
    if parts[0].upper() == "DOC":
        return "Document"
    if parts[0].lower() == "comp":
        return "Component"
    return LABEL_BY_ID_CODE.get(parts[1].upper(), "") if len(parts) > 1 else ""


def belongs_to_stamped_cypher(label: str) -> str:
    """REINFORCEMENT_STAMPED_CYPHER for BELONGS_TO edges of ONE source label."""
    return (
        "UNWIND $rows AS row "
        f"MATCH (a:{label} {{record_id: row.src}})-[r:BELONGS_TO]->(b:Project {{project_id: row.dst}}) "
        "WHERE coalesce(r.flow_cycle, '') <> $cycle "
        "WITH DISTINCT r, row "
        "SET r.flow_weight = coalesce(r.flow_weight, $default) "
        "  + $delta * row.flow - $mu * coalesce(r.flow_weight, $default), "
        "r.flow_cycle = $cycle"
    )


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
    "RETURN elementId(r) AS id, a.record_id AS src, type(r) AS rtype, coalesce(b.record_id, b.project_id) AS dst"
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
