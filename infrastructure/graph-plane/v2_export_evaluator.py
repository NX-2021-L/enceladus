"""ENC-TSK-T86-0A to 0D: a small plain-Python evaluator of the listed read statements over the rows of ONE Neo4j export.

Neo4j no longer holds the states of older nights, so the reference of the V2 hot-path set is computed from the export itself: this file answers
the statements of backend/lambda/neo4j_backup/read_statements.json (the ones the six functions send on user requests) by walking the export's
nodes and relationships, and returns rows in the SAME shape the graph function returns them, so read_compare_canon digests them with the one
canonical form both engines use. A statement it cannot evaluate from an export is listed as NOT COVERED with the reason; it is never passed.

Pure standard library. No engine, no network. The evaluator proves itself once against the Neo4j digest of the same night (see graph_plane_ops).
"""
from __future__ import annotations

import collections
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

HOT_PATH_IDS = ("R01", "R02", "R03", "R04", "R13", "R14", "R15", "R16", "R17", "R19", "R20", "R21", "R23", "R24", "R25", "R26")
HELPER_IDS = ("R62", "R63")  # the helpers that decide R26 and R02 under the canon rules
NOT_COVERED = {
    "R26": "its edges depend on which shortest path an engine picks (canon: informative); the helper R62 decides and is evaluated",
}
SCORE_WEIGHTS = {"IMPLEMENTS": 1.0, "ADDRESSES": 0.9, "INVESTIGATES": 0.85, "INVESTIGATED_BY": 0.85, "RELATED_TO": 0.75, "LEARNED_FROM": 0.7,
                 "HANDS_OFF": 0.65, "CHILD_OF": 0.6, "PLAN_CONTAINS": 0.55, "TRACKS_WAVE_OF": 0.5, "HAS_WAVE_DOC": 0.5, "BELONGS_TO": 0.3}
OTHER_WEIGHT = 0.4
COUNT_TYPES = frozenset(SCORE_WEIGHTS)
WALK_TYPES = frozenset(SCORE_WEIGHTS)


class ExportGraph:
    """The export as a graph: nodes by element id with labels and properties, relationships with type, ends and properties."""

    def __init__(self, nodes: List[Tuple[str, List[str], Dict[str, Any]]], rels: List[Tuple[str, str, str, Dict[str, Any]]]):
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.by_record: Dict[str, List[str]] = collections.defaultdict(list)
        for eid, labels, props in nodes:
            self.nodes[eid] = {"id": eid, "labels": sorted(labels or []), "properties": props or {}}
            rid = (props or {}).get("record_id")
            if isinstance(rid, str):
                self.by_record[rid].append(eid)
        self.rels: List[Dict[str, Any]] = []
        self.adj: Dict[str, List[int]] = collections.defaultdict(list)   # node eid -> indexes of the relationships that touch it
        self.dropped = 0
        for t, s, e, p in rels:
            if s not in self.nodes or e not in self.nodes:
                self.dropped += 1
                continue
            i = len(self.rels)
            self.rels.append({"type": t, "start": s, "end": e, "properties": p or {}})
            self.adj[s].append(i)
            if e != s:
                self.adj[e].append(i)

    def node(self, eid: str) -> Dict[str, Any]:
        n = self.nodes[eid]
        return {"$graph": "node", "id": n["id"], "labels": n["labels"], "properties": n["properties"]}

    def anchors(self, rid: Any, project_id: Any) -> List[str]:
        return [e for e in self.by_record.get(rid, []) if self.nodes[e]["properties"].get("project_id") == project_id] if isinstance(rid, str) else []

    def trails(self, start: str, types: Optional[frozenset], direction: str, min_len: int, max_len: int,
               rel_ok: Optional[Callable[[Dict[str, Any]], bool]] = None) -> Iterable[Tuple[List[int], List[str]]]:
        """Every trail (no relationship twice) of min_len..max_len hops from start: (relationship indexes, node eids along it)."""
        def step(node: str, used: Tuple[int, ...], path_nodes: Tuple[str, ...]):
            if len(used) >= max_len:
                return
            for i in self.adj.get(node, ()):
                if i in used:
                    continue
                r = self.rels[i]
                if types is not None and r["type"] not in types:
                    continue
                if rel_ok is not None and not rel_ok(r):
                    continue
                nexts = []
                if direction in ("out", "both") and r["start"] == node:
                    nexts.append(r["end"])
                if direction in ("in", "both") and r["end"] == node and not (direction == "both" and r["start"] == node):
                    nexts.append(r["start"])
                for nxt in nexts:
                    u2, n2 = used + (i,), path_nodes + (nxt,)
                    if len(u2) >= min_len:
                        yield list(u2), list(n2)
                    yield from step(nxt, u2, n2)
        yield from step(start, (), (start,))

    def shortest(self, a: str, b: str, types: Optional[frozenset], max_len: int) -> List[Tuple[List[int], List[str]]]:
        """All shortest paths a..b of at most max_len hops (undirected), by breadth first search; empty when none."""
        if a == b:
            return []
        dist = {a: 0}
        parents: Dict[str, List[Tuple[str, int]]] = collections.defaultdict(list)
        frontier = [a]
        for d in range(1, max_len + 1):
            nxt: List[str] = []
            for u in frontier:
                for i in self.adj.get(u, ()):
                    r = self.rels[i]
                    if types is not None and r["type"] not in types:
                        continue
                    v = r["end"] if r["start"] == u else r["start"]
                    if v not in dist:
                        dist[v] = d
                        nxt.append(v)
                    if dist[v] == d:
                        parents[v].append((u, i))
            if b in dist:
                break
            frontier = nxt
        if b not in dist:
            return []
        out: List[Tuple[List[int], List[str]]] = []

        def back(v: str, rels: List[int], nodes: List[str]) -> None:
            if v == a:
                out.append((list(reversed(rels)), list(reversed(nodes))))
                return
            for u, i in parents[v]:
                back(u, rels + [i], nodes + [u])

        back(b, [], [b])
        return out

    def path_object(self, rels: List[int], nodes: List[str]) -> Dict[str, Any]:
        return {"$graph": "path", "nodes": [self.node(n) for n in nodes],
                "relationships": [{"type": self.rels[i]["type"], "start": self.rels[i]["start"], "end": self.rels[i]["end"]} for i in rels]}


def _union(text: str) -> frozenset:
    m = re.search(r"\[:([A-Za-z_|]+)\*", text)
    return frozenset(m.group(1).split("|")) if m else frozenset()


def _weight_ok(r: Dict[str, Any]) -> bool:
    w = r["properties"].get("weight")
    return (1.0 if w is None else w) >= 0.5


def _nodeset(g: ExportGraph, eids: Iterable[str]) -> List[Dict[str, Any]]:
    return [{"n": g.node(e)} for e in dict.fromkeys(eids)]


class Evaluator:
    """execute(text, params) -> (columns, rows) for the listed statement ``text``; raises NotCovered for anything it does not know."""

    class NotCovered(Exception):
        pass

    def __init__(self, graph: ExportGraph, listed: Dict[str, Dict[str, Any]]):
        self.g = graph
        self.by_text = {s["statement"]: i for i, s in listed.items()}
        self.union_cache: Dict[str, frozenset] = {}
        self.mixed_pairs: Dict[str, set] = {"R03": set(), "R16": set()}   # pairs whose shortest paths are BOTH through the Project hub and not

    def covered(self, stmt_id: str) -> bool:
        return stmt_id in HOT_PATH_IDS + HELPER_IDS and stmt_id not in NOT_COVERED

    def execute(self, text: str, params: Dict[str, Any]) -> Tuple[List[str], List[Dict[str, Any]]]:
        sid = self.by_text.get(text)
        if sid is None or not hasattr(self, "_" + sid):
            raise Evaluator.NotCovered(f"no evaluator for this statement text ({sid or 'unlisted'})")
        return getattr(self, "_" + sid)(text, params)

    # -- node sets (the nodes of every path) ------------------------------------------------------------------------------------
    def _walk_nodes(self, params: Dict[str, Any], types: frozenset, direction: str, max_len: int, rel_ok=None) -> List[str]:
        out: List[str] = []
        for s in self.g.anchors(params["record_id"], params["project_id"]):
            for _r, nodes in self.g.trails(s, types, direction, 1, max_len, rel_ok):
                out.extend(nodes)
        return out

    def _R01(self, text, p):
        return ["n"], _nodeset(self.g, self._walk_nodes(p, frozenset({"CHILD_OF"}), "out", 2))

    def _R13(self, text, p):
        return ["n"], _nodeset(self.g, self._walk_nodes(p, frozenset({"RELATED_TO"}), "out", 2, _weight_ok))

    def _R14(self, text, p):
        return ["n"], _nodeset(self.g, self._walk_nodes(p, frozenset({"RELATED_TO"}), "in", 2, _weight_ok))

    def _R15(self, text, p):
        return ["n"], _nodeset(self.g, self._walk_nodes(p, frozenset({"RELATED_TO"}), "both", 2, _weight_ok))

    def _R25(self, text, p):
        rids = set(p["rids"])
        rows = [{"n": self.g.node(e)} for e, n in self.g.nodes.items()
                if n["properties"].get("project_id") == p["project_id"] and n["properties"].get("superseded_by") is None
                and n["properties"].get("record_id") in rids]
        return ["n"], rows

    # -- neighbours -------------------------------------------------------------------------------------------------------------
    def _neighbors(self, p) -> Dict[Tuple[str, str], int]:
        best: Dict[Tuple[str, str], int] = {}
        for s in self.g.anchors(p["record_id"], p["project_id"]):
            for rels, nodes in self.g.trails(s, None, "both", 1, 2):
                k = (s, nodes[-1])
                best[k] = min(best.get(k, 99), len(rels))
        return best

    def _R02(self, text, p):
        rows = [{"neighbor": self.g.node(nb), "start": self.g.node(s), "path_lists": []} for (s, nb) in self._neighbors(p)]
        return ["neighbor", "start", "path_lists"], rows[:p["limit"]]

    def _R63(self, text, p):
        rows = [{"target": self.g.nodes[nb]["properties"].get("record_id"), "hops": d} for (s, nb), d in self._neighbors(p).items()]
        return ["target", "hops"], rows[:p["limit"]]

    # -- shortest paths ---------------------------------------------------------------------------------------------------------
    def _path(self, sid, p, max_len):
        rows = []
        for a in self.g.anchors(p["from_id"], p["project_id"]):
            for b in self.g.anchors(p["to_id"], p["project_id"]):
                found = self.g.shortest(a, b, None, max_len)
                # Neo4j returns ONE shortest path and the statement then filters it with NONE(Project): a path through the Project hub gives no row
                clean = [x for x in found if not any("Project" in self.g.nodes[n]["labels"] for n in x[1])]
                if clean and len(clean) < len(found):
                    # Neo4j returns ONE shortest path and filters it: with both kinds present it may return no row, the evaluator returns one.
                    # Counted so that a difference on such a pair is recognised as this case (no rule is widened for it).
                    self.mixed_pairs[sid].add((p["from_id"], p["to_id"]))
                if clean:
                    rows.append({"path": self.g.path_object(*clean[0])})
        return ["path"], rows

    def _R03(self, text, p):
        return self._path("R03", p, 2)

    def _R16(self, text, p):
        return self._path("R16", p, 5)

    def _R62(self, text, p):
        types = self.union_cache.setdefault(text, _union(text))
        rows = []
        for a in self.g.anchors(p["rid"], p["pid"]):
            for rid in p["rids"]:
                if rid == p["rid"]:
                    continue
                for b in self.g.anchors(rid, p["pid"]):
                    found = self.g.shortest(a, b, types, 3)
                    if found:
                        rows.append({"target": rid, "hops": len(found[0][0])})
        return ["target", "hops"], rows

    # -- searches ---------------------------------------------------------------------------------------------------------------
    def _search(self, p, label: Optional[str]):
        q = str(p["search_query"])
        low, up = q.lower(), q.upper()
        rows = []
        for e, n in self.g.nodes.items():
            pr = n["properties"]
            if pr.get("project_id") != p["project_id"] or (label and label not in n["labels"]):
                continue
            title, rid = pr.get("title"), pr.get("record_id")
            if not ((isinstance(title, str) and low in title.lower()) or (isinstance(rid, str) and up in rid)):
                continue
            nbs: Dict[str, None] = {}
            for i in self.g.adj.get(e, ()):
                r = self.g.rels[i]
                other = r["end"] if r["start"] == e else r["start"]
                if self.g.nodes[other]["properties"].get("project_id") == p["project_id"]:
                    nbs[other] = None
            rows.append({"n": self.g.node(e), "neighbors": [self.g.node(x) for x in nbs]})
        return ["n", "neighbors"], rows[:p["limit"]]

    def _R04(self, text, p):
        return self._search(p, "Task")

    def _R17(self, text, p):
        return self._search(p, None)

    def _tokens(self, p, label: Optional[str]):
        toks = [t for t in p["tokens"]]
        rows = []
        for e, n in self.g.nodes.items():
            pr = n["properties"]
            if pr.get("project_id") != p["project_id"] or (label and label not in n["labels"]):
                continue
            title = (pr.get("title") or "")
            title = title.lower() if isinstance(title, str) else ""
            score = 0.0
            for t in toks:
                score = score + (3.0 if t in title else 0.0)
            if score > 0.0:
                rows.append({"rid": pr.get("record_id"), "score": score})
        rows.sort(key=lambda r: -r["score"])
        return ["rid", "score"], rows[:p["limit"]]

    def _R19(self, text, p):
        return self._tokens(p, None)

    def _R20(self, text, p):
        return self._tokens(p, "Issue")

    def _R21(self, text, p):
        for e in self.g.anchors(p["rid"], p["project_id"]):
            pr = self.g.nodes[e]["properties"]
            return ["embedding", "title", "intent"], [{"embedding": pr.get("embedding"), "title": pr.get("title"), "intent": pr.get("intent")}]
        return ["embedding", "title", "intent"], []

    def _R23(self, text, p):
        n = 0
        for e in self.g.anchors(p["rid"], p["project_id"]):
            n += sum(1 for i in self.g.adj.get(e, ()) if self.g.rels[i]["type"] in COUNT_TYPES)
        return ["degree"], [{"degree": n}]

    def _R24(self, text, p):
        score: Dict[str, float] = collections.defaultdict(float)
        for a in self.g.anchors(p["rid"], p["project_id"]):
            for rels, nodes in self.g.trails(a, WALK_TYPES, "both", 1, 3):
                nb = self.g.nodes[nodes[-1]]["properties"]
                if nb.get("project_id") != p["project_id"] or not isinstance(nb.get("record_id"), str) or nb["record_id"] == p["rid"]:
                    continue
                s = 0.0
                for i in rels:
                    r = self.g.rels[i]
                    fw = r["properties"].get("flow_weight")
                    s = s + SCORE_WEIGHTS.get(r["type"], OTHER_WEIGHT) * (1.0 if fw is None else fw)
                score[nb["record_id"]] += s * (0.85 ** len(rels))
        rows = [{"rid": k, "score": v} for k, v in score.items()]
        rows.sort(key=lambda r: -r["score"])
        return ["rid", "score"], rows[:p["limit"]]


def reference_titles(ev: Evaluator, listed: Dict[str, Dict[str, Any]], canon: Any) -> Dict[str, Any]:
    """anchor -> title, from the export, through the evaluator's R21 (the statement the canon names for titles)."""
    stmt = listed[canon.TITLE_STATEMENT]["statement"]
    out: Dict[str, Any] = {}
    for a in canon.ANCHORS:
        _c, rows = ev.execute(stmt, {"project_id": canon.PROJECT_ID, "rid": a})
        if rows:
            out[a] = rows[0].get("title")
    return out


def evaluate_statements(ev: Evaluator, listed: Dict[str, Dict[str, Any]], canon: Any, ids: Iterable[str]) -> Dict[str, Dict[str, Any]]:
    """One digest document per statement id (the same shape canon.run_statement gives an engine), or {"not_covered": reason}."""
    titles = reference_titles(ev, listed, canon)
    out: Dict[str, Dict[str, Any]] = {}
    for i in ids:
        if i in NOT_COVERED or not ev.covered(i):
            out[i] = {"id": i, "not_covered": NOT_COVERED.get(i, "no evaluator for this statement")}
            continue
        try:
            out[i] = canon.run_statement(listed[i], ev.execute, titles)
        except Evaluator.NotCovered as exc:
            out[i] = {"id": i, "not_covered": str(exc)}
    return out
