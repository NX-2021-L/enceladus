"""ENC-TSK-T87-0H criterion 4: the morning-after gap report.

After the nightly Neo4j export, the same function reads the graph function's FalkorDB the way the FalkorDB export does and lists, by id, every
node and relationship that is MISSING or DIFFERENT on FalkorDB against the export it just wrote, leaving out the records changed after the
export started. A document under the gamma backup prefix (<run prefix>gap-report.json) holds the lists (at most MAX_IDS per class, with
totals) and one log line holds the counts. A failed comparison never fails the export: the caller catches everything.

One canonical form for both engines: the rule of graph_plane_ops.property_digest (ENC-TSK-T85-0R): null equals absent, an integral number is
the int, other numbers have 12 significant digits, a vector is compared as float32, and the properties Neo4j's flow-weight refresh rewrites
(flow_weight, last_watermark_epoch_ms, last_refresh) are left out, as is flow_cycle, the stamp FalkorDB's refresh alone writes (ENC-TSK-V40-0C).
test_gap_report_t87_0h pins this copy against the plane's.

A status of ok means nothing was left unexplained: any missing, different, extra or ambiguous record makes it "differences". The same read of
FalkorDB is also checked against the plane's own tracker and documents tables (tracker_compare, its own document and log line).
"""
from __future__ import annotations

import collections
import datetime as _dt
import hashlib
import json
import struct
from typing import Any, Dict, List, Optional, Tuple

MAX_IDS = 200
VECTOR_MIN_DIM = 32
LEFT_OUT_PROPERTIES = ("flow_weight", "last_watermark_epoch_ms", "last_refresh", "flow_cycle")
UNEXPLAINED_COUNTS = ("extra_on_falkordb", "rels_extra_on_falkordb", "ambiguous_duplicate_key", "rels_ambiguous_duplicate")
NEO4J_ONLY_LABELS = {"GdsProjectionMeta": "written by refresh_projection on Neo4j only, never replayed to FalkorDB"}
CLASSES = ("nodes_missing", "nodes_different", "relationships_missing", "relationships_different")


def canonical_value(v: Any) -> Any:
    if isinstance(v, bool) or v is None or isinstance(v, str):
        return v
    if isinstance(v, int):
        return v
    if isinstance(v, float):
        if v != v or v in (float("inf"), float("-inf")):
            return str(v)
        return int(v) if v == int(v) else float(f"{v:.12g}")
    if isinstance(v, list):
        return [canonical_value(x) for x in v]
    if isinstance(v, dict):
        return {k: canonical_value(x) for k, x in sorted(v.items()) if x is not None}
    return str(v)


def _is_vector(value: Any) -> bool:
    return (isinstance(value, list) and len(value) >= VECTOR_MIN_DIM
            and all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in value))


def vector_digest(vec: List[float]) -> str:
    h = hashlib.sha256()
    h.update(struct.pack("<%df" % len(vec), *[float(x) for x in vec]))
    return h.hexdigest()


def property_digest(props: Optional[Dict[str, Any]]) -> str:
    out: Dict[str, Any] = {}
    for k, v in sorted((props or {}).items()):
        if v is None or k in LEFT_OUT_PROPERTIES:
            continue
        if _is_vector(v):
            out[k] = {"vector_float32": vector_digest(v), "dim": len(v)}
        elif k == "embedding":
            out[k] = "<vector>"
        else:
            out[k] = canonical_value(v)
    return hashlib.sha256(json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()


def _parse_ts(value: Any) -> Optional[_dt.datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        t = _dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=_dt.timezone.utc)


def _label_key(labels: Any) -> str:
    return ":".join(sorted(labels or [])) or "(no label)"


def node_id(rec: Dict[str, Any]) -> Optional[str]:
    """label set : stable key. Both engines go through the same record shaping, so the same node has the same id."""
    return None if rec.get("key") is None else "%s:%s" % (_label_key(rec.get("labels")), rec["key"])


def rel_id(rec: Dict[str, Any]) -> Optional[str]:
    if rec.get("start_key") is None or rec.get("end_key") is None:
        return None
    return "%s|%s:%s->%s:%s" % (rec["type"], _label_key(rec.get("start_labels")), rec["start_key"],
                                _label_key(rec.get("end_labels")), rec["end_key"])


class Collector:
    """Filled while the Neo4j export streams: per node and per relationship its id, digest and time property."""

    def __init__(self, facts: bool = False) -> None:
        self.facts = facts   # keep what tracker_compare needs (FalkorDB's side only)
        self.node_facts: Dict[Tuple[str, str], Tuple[Any, Any, bool, Any]] = {}   # (label, key) -> (title, status, placeholder, updated_at)
        self.row_edges: set = set()   # (type, source, target) of the edges that carry source_id, the ones a relationship row projects
        self.nodes: Dict[str, List[Tuple[str, Optional[str], str]]] = collections.defaultdict(list)   # id -> [(digest, updated_at, labels)]
        self.rels: Dict[str, List[Tuple[str, Optional[str]]]] = collections.defaultdict(list)          # id -> [(digest, created_at)]
        self.no_key = {"nodes": 0, "relationships": 0}
        self.failed: Optional[str] = None   # error type of the first collection failure: collecting is off from then on

    def disable(self, error_type: str) -> None:
        self.failed = error_type
        self.nodes.clear()
        self.rels.clear()

    def add_node(self, rec: Dict[str, Any]) -> None:
        nid = node_id(rec)
        if nid is None:
            self.no_key["nodes"] += 1
            return
        p = rec.get("properties") or {}
        if self.facts:
            for label in rec.get("labels") or []:
                if label in TRACKER_LABELS.values():
                    self.node_facts[(label, str(rec["key"]))] = (p.get("title"), p.get("status"), bool(p.get("is_placeholder")), p.get("updated_at"))
        self.nodes[nid].append((property_digest(p), p.get("updated_at"), ":".join(sorted(rec.get("labels") or []))))

    def add_rel(self, rec: Dict[str, Any]) -> None:
        rid = rel_id(rec)
        if rid is None:
            self.no_key["relationships"] += 1
            return
        p = rec.get("properties") or {}
        if self.facts and p.get("source_id") is not None:
            self.row_edges.add((rec["type"], str(rec["start_key"]), str(rec["end_key"])))
        self.rels[rid].append((property_digest(p), p.get("created_at")))


def compare(collector: Collector, fk: Collector, started: _dt.datetime) -> Dict[str, Any]:
    """``collector`` holds the export's records, ``fk`` FalkorDB's: both filled while their pages streamed, so neither side ever kept a full
    record (only id, digest and time property). Nothing here is written to either engine."""
    fk_nodes = fk.nodes
    fk_rels = fk.rels
    fk_no_key = fk.no_key

    def after(ts: Any) -> bool:
        t = _parse_ts(ts)
        return t is not None and t >= started

    ids: Dict[str, List[str]] = {c: [] for c in CLASSES}
    totals = {c: 0 for c in CLASSES}
    counts: Dict[str, int] = collections.Counter()
    changed_nodes: set = set()

    def note(cls: str, ident: str) -> None:
        totals[cls] += 1
        if len(ids[cls]) < MAX_IDS:
            ids[cls].append(ident)

    for nid in sorted(set(collector.nodes) | set(fk_nodes)):
        e, f = collector.nodes.get(nid, []), fk_nodes.get(nid, [])
        label = (e[0][2] if e else nid.split(":", 1)[0])
        if any(x in NEO4J_ONLY_LABELS for x in label.split(":")) and not f:
            counts["neo4j_only_by_design"] += 1
            continue
        if len(e) > 1 or len(f) > 1:
            if len(e) == len(f) and sorted(x[0] for x in e) == sorted(x[0] for x in f):
                counts["equal"] += 1
            else:
                counts["ambiguous_duplicate_key"] += 1
            continue
        if any(after(x[1]) for x in e) or any(after(x[1]) for x in f):
            counts["changed_after_export_started"] += 1
            changed_nodes.add(nid)
            continue
        if not f:
            if e:
                note("nodes_missing", nid)
            continue
        if not e:
            counts["extra_on_falkordb"] += 1
            continue
        if e[0][0] == f[0][0]:
            counts["equal"] += 1
        else:
            note("nodes_different", nid)

    def ends(rid: str) -> Tuple[str, str]:
        left, right = rid.split("|", 1)[1].split("->", 1)
        return left, right

    for rid in sorted(set(collector.rels) | set(fk_rels)):
        e, f = collector.rels.get(rid, []), fk_rels.get(rid, [])
        if len(e) > 1 or len(f) > 1:
            if len(e) == len(f) and sorted(x[0] for x in e) == sorted(x[0] for x in f):
                counts["rels_equal"] += 1
            else:
                counts["rels_ambiguous_duplicate"] += 1
            continue
        left, right = ends(rid)
        end_ids = (left, right)
        if (any(after(x[1]) for x in e) or any(after(x[1]) for x in f) or any(x in changed_nodes for x in end_ids)):
            counts["rels_changed_after_export_started"] += 1
            continue
        if not f:
            if e:
                note("relationships_missing", rid)
            continue
        if not e:
            counts["rels_extra_on_falkordb"] += 1
            continue
        if e[0][0] == f[0][0]:
            counts["rels_equal"] += 1
        else:
            note("relationships_different", rid)

    unexplained = {c: counts.get(c, 0) for c in UNEXPLAINED_COUNTS if counts.get(c, 0)}
    if collector.no_key != fk_no_key:
        unexplained["without_stable_key_counts_differ"] = 1
    status = "differences" if unexplained or any(totals.values()) else "ok"
    return {"status": status, "unexplained": unexplained, "totals": totals, "ids": ids, "ids_cap_per_class": MAX_IDS,
            "also_counted": dict(sorted(counts.items())),
            "without_stable_key": {"export": dict(collector.no_key), "falkordb": fk_no_key},
            "left_out_properties": list(LEFT_OUT_PROPERTIES),
            "export_nodes": sum(len(v) for v in collector.nodes.values()), "export_relationships": sum(len(v) for v in collector.rels.values()),
            "falkordb_nodes": sum(len(v) for v in fk_nodes.values()), "falkordb_relationships": sum(len(v) for v in fk_rels.values())}


def _changed_after_export(doc: Dict[str, Any]) -> Any:
    """Records changed after the export started: 0 when the comparison ran and counted none (the counter only exists once it is incremented);
    "unknown" when no comparison ran (status neither ok nor differences), never None."""
    if doc.get("status") not in ("ok", "differences"):
        return "unknown"
    return (doc.get("also_counted") or {}).get("changed_after_export_started", 0)


def log_line(doc: Dict[str, Any]) -> str:
    t = doc.get("totals") or {}
    return ("[GAP-REPORT] status=%s nodes_missing=%s nodes_different=%s relationships_missing=%s relationships_different=%s "
            "changed_after_export=%s key=%s" % (doc.get("status"), t.get("nodes_missing"), t.get("nodes_different"),
                                                 t.get("relationships_missing"), t.get("relationships_different"),
                                                 _changed_after_export(doc), doc.get("key")))


# ---------------------------------------------------------------------------
# ENC-TSK-V40-0C: FalkorDB against the plane's own tracker and documents tables
# ---------------------------------------------------------------------------
# Copies of graph-sync's maps (the backup package does not ship graph-sync); test_gap_report_t87_0h pins them against its source.
TRACKER_LABELS = {"task": "Task", "issue": "Issue", "feature": "Feature", "plan": "Plan", "lesson": "Lesson", "document": "Document",
                  "generation": "Generation", "recipe": "Recipe", "recipe_run": "RecipeRun"}
EDGE_TYPES = {
    "blocks": "BLOCKS", "blocked-by": "BLOCKED_BY", "duplicates": "DUPLICATES", "duplicated-by": "DUPLICATED_BY",
    "relates-to": "RELATED_TO", "parent-of": "PARENT_OF", "child-of": "CHILD_OF_TYPED", "depends-on": "DEPENDS_ON",
    "depended-on-by": "DEPENDED_ON_BY", "clones": "CLONES", "cloned-by": "CLONED_BY", "affects": "AFFECTS",
    "affected-by": "AFFECTED_BY", "tests": "TESTS", "tested-by": "TESTED_BY", "consumes-from": "CONSUMES_FROM",
    "produces-for": "PRODUCES_FOR", "plan-contains": "PLAN_CONTAINS", "plan-attached-doc": "PLAN_ATTACHED_DOC",
    "plan-implements": "PLAN_IMPLEMENTS", "learned-from": "LEARNED_FROM", "teaches": "TEACHES", "supersedes": "SUPERSEDES",
    "superseded-by": "SUPERSEDED_BY", "hands-off": "HANDS_OFF", "handed-off-by": "HANDED_OFF_BY", "dispatches": "DISPATCHES",
    "dispatched-by": "DISPATCHED_BY", "component-proposed-by": "COMPONENT_PROPOSED_BY", "proposes-component": "PROPOSES_COMPONENT",
    "doc-attached-to-plan": "DOC_ATTACHED_TO_PLAN", "informed-by": "INFORMED_BY", "informs": "INFORMS",
    "investigates": "INVESTIGATES", "investigated-by": "INVESTIGATED_BY", "tracks-wave-of": "TRACKS_WAVE_OF",
    "has-wave-doc": "HAS_WAVE_DOC", "succeeds": "SUCCEEDS", "belongs-to-generation": "BELONGS_TO_GENERATION",
    "synthesized-in": "SYNTHESIZED_IN", "seeds-thesis-of": "SEEDS_THESIS_OF", "advances-generation": "ADVANCES_GENERATION",
    "targets-generation": "TARGETS_GENERATION", "executes-within": "EXECUTES_WITHIN", "designs": "DESIGNS",
    "designed-by": "DESIGNED_BY", "implements": "IMPLEMENTS", "implemented-by": "IMPLEMENTED_BY", "deploys": "DEPLOYS",
    "deployed-by": "DEPLOYED_BY", "pathway-traversed": "PATHWAY_TRAVERSED", "traversed-by": "TRAVERSED_BY",
    "authenticated-as": "AUTHENTICATED_AS", "owned-by": "OWNED_BY", "derived-from": "DERIVED_FROM", "triggered-by": "TRIGGERED_BY",
    "mutated": "MUTATED", "consolidated-from": "CONSOLIDATED_FROM", "consolidates": "CONSOLIDATES", "proposed-by": "PROPOSED_BY",
    "proposes": "PROPOSES", "recipe-uses-tool": "RECIPE_USES_TOOL", "tool-used-by-recipe": "TOOL_USED_BY_RECIPE",
    "recipe-serves-project": "RECIPE_SERVES_PROJECT", "project-served-by-recipe": "PROJECT_SERVED_BY_RECIPE",
    "recipe-implements-feature": "RECIPE_IMPLEMENTS_FEATURE", "implemented-by-recipe": "IMPLEMENTED_BY_RECIPE",
    "run-instance-of-recipe": "RUN_INSTANCE_OF_RECIPE", "recipe-has-run": "RECIPE_HAS_RUN",
    "run-opened-escalation": "RUN_OPENED_ESCALATION", "escalation-opened-by-run": "ESCALATION_OPENED_BY_RUN",
}
BUILT_FROM_OTHER_STORES = ("Generation", "Recipe", "RecipeRun")
TRACKER_CLASSES = ("node_missing", "node_placeholder", "node_different", "node_extra", "relationship_missing", "relationship_extra")
_PROJECTION = "record_id, document_id, record_type, title, #s, relationship_type, source_id, target_id, updated_at, created_at"


def scan_rows(client: Any, table: str) -> List[Dict[str, str]]:
    """Every row of ``table``, only the attributes the check reads. Strings and numbers only."""
    rows: List[Dict[str, str]] = []
    kwargs: Dict[str, Any] = {"TableName": table, "ProjectionExpression": _PROJECTION, "ExpressionAttributeNames": {"#s": "status"}}
    while True:
        page = client.scan(**kwargs)
        rows.extend({k: v.get("S") or v.get("N") or "" for k, v in item.items()} for item in page.get("Items", []))
        if not page.get("LastEvaluatedKey"):
            return rows
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def _bare(record_id: str) -> str:
    return record_id.split("#", 1)[-1]


def tracker_compare(tracker_rows: List[Dict[str, str]], document_rows: List[Dict[str, str]], fk: Collector,
                    started: _dt.datetime) -> Dict[str, Any]:
    """One node per record with the row's title and status, one edge per live relationship row. Edges graph-sync derives from record
    fields are not compared. Rows and nodes written after ``started`` are left out."""
    def after(ts: Any) -> bool:
        t = _parse_ts(ts)
        return t is not None and t >= started

    want_nodes: Dict[Tuple[str, str], Dict[str, str]] = {}
    want_edges: set = set()
    recent: set = set()
    for is_document, rows in ((False, tracker_rows), (True, document_rows)):
        for row in rows:
            rid = row.get("record_id") or row.get("document_id") or ""
            if rid.startswith("counter#"):
                continue
            kind = row.get("record_type") or ("document" if is_document else "")
            if kind == "relationship":
                edge = EDGE_TYPES.get(row.get("relationship_type", ""))
                if edge and row.get("status") != "archived":
                    key = (edge, _bare(row.get("source_id", "")), _bare(row.get("target_id", "")))
                    want_edges.add(key)
                    if after(row.get("created_at")) or after(row.get("updated_at")):
                        recent.add(key)
            elif kind in TRACKER_LABELS:
                key = (TRACKER_LABELS[kind], _bare(rid))
                want_nodes[key] = row
                if after(row.get("updated_at")):
                    recent.add(key)

    found: Dict[str, List[str]] = {c: [] for c in TRACKER_CLASSES}
    for key, row in want_nodes.items():
        if key in recent:
            continue
        fact = fk.node_facts.get(key)
        ident = ":".join(key)
        if fact is None:
            found["node_missing"].append(ident)
        elif fact[2]:
            found["node_placeholder"].append(ident)
        else:
            wrong = [name for name, have in (("title", fact[0]), ("status", fact[1]))
                     if have is not None and row.get(name) and not row[name].strip().startswith(str(have).strip())]
            if wrong:
                found["node_different"].append("%s (%s)" % (ident, ", ".join(wrong)))
    found["node_extra"] = [":".join(k) for k, fact in fk.node_facts.items()
                           if k not in want_nodes and not fact[2] and k[0] not in BUILT_FROM_OTHER_STORES and not after(fact[3])]
    found["relationship_missing"] = ["|".join(k) for k in want_edges - fk.row_edges if k not in recent]
    found["relationship_extra"] = ["|".join(k) for k in fk.row_edges - want_edges]
    totals = {c: len(v) for c, v in found.items()}
    return {"status": "differences" if any(totals.values()) else "ok", "totals": totals,
            "ids": {c: sorted(v)[:MAX_IDS] for c, v in found.items()}, "ids_cap_per_class": MAX_IDS,
            "tracker_records": len(want_nodes), "tracker_relationships": len(want_edges),
            "changed_after_export_started": len(recent)}


def tracker_log_line(doc: Dict[str, Any]) -> str:
    t = doc.get("totals") or {}
    return "[TRACKER-CHECK] status=%s %s key=%s" % (doc.get("status"), " ".join("%s=%s" % (c, t.get(c)) for c in TRACKER_CLASSES), doc.get("key"))
