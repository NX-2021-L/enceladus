"""ENC-TSK-T87-0H criterion 4: the morning-after gap report.

After the nightly Neo4j export, the same function reads the graph function's FalkorDB the way the FalkorDB export does and lists, by id, every
node and relationship that is MISSING or DIFFERENT on FalkorDB against the export it just wrote, leaving out the records changed after the
export started. A document under the gamma backup prefix (<run prefix>gap-report.json) holds the lists (at most MAX_IDS per class, with
totals) and one log line holds the counts. A failed comparison never fails the export: the caller catches everything.

One canonical form for both engines: the rule of graph_plane_ops.property_digest (ENC-TSK-T85-0R): null equals absent, an integral number is
the int, other numbers have 12 significant digits, a vector is compared as float32, and the properties Neo4j's flow-weight refresh rewrites
(flow_weight, last_watermark_epoch_ms, last_refresh) are left out and counted apart. test_gap_report_t87_0h pins this copy against the plane's.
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
LEFT_OUT_PROPERTIES = ("flow_weight", "last_watermark_epoch_ms", "last_refresh")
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

    def __init__(self) -> None:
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
        self.nodes[nid].append((property_digest(p), p.get("updated_at"), ":".join(sorted(rec.get("labels") or []))))

    def add_rel(self, rec: Dict[str, Any]) -> None:
        rid = rel_id(rec)
        if rid is None:
            self.no_key["relationships"] += 1
            return
        p = rec.get("properties") or {}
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

    return {"totals": totals, "ids": ids, "ids_cap_per_class": MAX_IDS,
            "also_counted": dict(sorted(counts.items())),
            "without_stable_key": {"export": dict(collector.no_key), "falkordb": fk_no_key},
            "left_out_properties": list(LEFT_OUT_PROPERTIES),
            "export_nodes": sum(len(v) for v in collector.nodes.values()), "export_relationships": sum(len(v) for v in collector.rels.values()),
            "falkordb_nodes": sum(len(v) for v in fk_nodes.values()), "falkordb_relationships": sum(len(v) for v in fk_rels.values())}


def _changed_after_export(doc: Dict[str, Any]) -> Any:
    """Records changed after the export started: 0 when the comparison ran and counted none (the counter only exists once it is incremented);
    "unknown" when no comparison ran (status not ok), never None."""
    if doc.get("status") != "ok":
        return "unknown"
    return (doc.get("also_counted") or {}).get("changed_after_export_started", 0)


def log_line(doc: Dict[str, Any]) -> str:
    t = doc.get("totals") or {}
    return ("[GAP-REPORT] status=%s nodes_missing=%s nodes_different=%s relationships_missing=%s relationships_different=%s "
            "changed_after_export=%s key=%s" % (doc.get("status"), t.get("nodes_missing"), t.get("nodes_different"),
                                                 t.get("relationships_missing"), t.get("relationships_different"),
                                                 _changed_after_export(doc), doc.get("key")))
