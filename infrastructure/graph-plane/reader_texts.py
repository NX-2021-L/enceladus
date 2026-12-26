"""ENC-TSK-T87-2B: the read-compare block ``reader_texts``: the reads the graph readers REALLY send, on gamma's FalkorDB only (no Neo4j call).

ENC-TSK-T87-0F criterion 2 asks that every read the code sends is in the comparison. The listed comparison (read_statements.json) runs the listed text; this
block covers the rest, in two parts:

  1. TEXTS THAT DIFFER from the compared ones (traversal R01 R13-R15, keyword R04 R17, neighbors R02, paged R11 R40 R34-R39, structural counts R41-R43,
     pathway R26): the reader's OWN function (graph_query_api's real code, loaded from the repository tree, run over this plane's graph function) is
     run on the key and its answer is compared with the listed FalkorDB text on the same key. No reader text is typed here: it is the reader that sends it,
     or a constant of the reader's own module, or (for a text built inside a function) a string constant read from that function's syntax tree.
  2. READS WITH NO ENTRY (laplacian vertices, hop and induced edges; sheaf vertex query, nodes and edges; path type allowlist; keyword index load;
     flow-weight pending cycle): the expected rows are computed from the stored Neo4j export the key was loaded from (the evaluator's ExportGraph) and
     compared with the rows FalkorDB answers to the reader's own code. Unordered results as sets; a LIMIT without a total order as: every row is in the
     expected set and the count is right.

What it does not do, and says: see NOT_RUN. The block is read only and informative: it never changes "passed". Evidence carries record ids and counts, never a
title, a property or a row. Standard library only (the readers are loaded without numpy or boto3)."""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import io
import json
import os
import re
import sys
import time
import types
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
GQA_DIR = os.path.join(ROOT, "backend", "lambda", "graph_query_api")
GS_DIR = os.path.join(ROOT, "backend", "lambda", "graph_sync")
GHM_FILE = os.path.join(ROOT, "backend", "lambda", "graph_health_metrics", "lambda_function.py")

PROJECT = "enceladus"
BLOCK_BUDGET_S = 240.0
MIN_FREE_SHARE = 0.30            # the other blocks' memory guard: under this share of the engine's memory free, a read is not started
BEST_CONNECTED = 2               # at least two of the best connected anchors in every per-anchor text
MAX_IDS_SHOWN = 10               # ids named in the evidence per entry (record ids and counts only)
KEYWORD_CAP = 100                # MAX_RESULTS of the reader (neighbors, keyword)

NOT_RUN = [
    {"statement": "titan existing hash without project_id (second form of R44)", "function": "titan_embedding_backfill",
     "reason": "the function must not run on a plane without Neo4j (ENC-TSK-U07-0Z)"},
    {"statement": "backup node and relationship counts, index and schema reads", "function": "neo4j_backup",
     "reason": "engine specific (Neo4j SHOW INDEXES, FalkorDB schema reads); the counts are covered by compare-graphs"},
    {"statement": "neo4j_backup's own keyword and vector reference reads", "function": "neo4j_backup",
     "reason": "they read the Neo4j side only: they are the source of the comparison, not a FalkorDB reader"},
    {"statement": "vector search, vector neighbours, paged ids, index listing, dedup pair query", "function": "graph_query_api",
     "reason": "compared by the vector and pair sections of read-compare, not as statements"},
    {"statement": "GDS projection statements, id lookup after PageRank, probe_standing_projection", "function": "graph_query_api",
     "reason": "not reachable on FalkorDB (refused or skipped on this engine)"},
    {"statement": "edge id to triple read", "function": "graph_query_api",
     "reason": "Neo4j readers only"},
]


LIMITS = [
    "1. Part 2 needs the rehearsal key: the export equals only a graph loaded from it. On a key that names no export part 2 is reported not run and never counted; part 1 (FalkorDB against FalkorDB) always runs.",
    "2. Engine ids do not exist in the export. Reads that page or order by engine id (keyword index load, R11, R40, R34 to R39) are compared as sets of rows keyed by record id or by the edge triple, never by order or page boundary; a page boundary or id-order fault is shown by part 1 (paged against whole read, same engine), not by part 2.",
    "3. A LIMIT without a total order (neighbors LIMIT 100 by distance only, sheaf vertex and edge reads, keyword first page) is checked as: every returned row is in the expected set and the count is min(limit, expected total); for neighbors also that the cut is announced. Never claimed equal.",
    "4. Shortest-path choice (R26): where several equally short paths exist an engine may pick differently between two texts; such a case is named, not counted equal. The flow-weight pending cycle reads one meta node without a record id: it is read from the raw export rows; absent in both is equal. Vectors are compared as float32, not bit for bit.",
    "5. The tests run over a fake function; the layer's seam rewrite of statements sent through repo.query is not applied here (the allowlist read).",
]

# ---------------------------------------------------------------------------------------------------------------------------
# loading the readers (the repository's own code), and a repository over this plane's graph function
# ---------------------------------------------------------------------------------------------------------------------------
def _load_by_path(name: str, path: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    sys.modules[name] = mod
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def load_readers() -> types.SimpleNamespace:
    """graph_query_api's own modules, loaded from this checkout (never copied), with graph_sync's graph_repo. The reader module is loaded under its own
    name so that no other lambda_function in the process is replaced."""
    for d in (GS_DIR, GQA_DIR):
        if d not in sys.path:
            sys.path.insert(0, d)
    import graph_repo as gr  # noqa: PLC0415
    import falkordb_forms as forms  # noqa: PLC0415
    import flow_weight_entropy as fwe  # noqa: PLC0415
    import flow_weight_refresh as fwr  # noqa: PLC0415
    import inproc_ppr as ppr  # noqa: PLC0415
    import dedup_convergence as dedup  # noqa: PLC0415

    lf = sys.modules.get("gqa_lambda_function") or _load_by_path("gqa_lambda_function", os.path.join(GQA_DIR, "lambda_function.py"))
    return types.SimpleNamespace(gr=gr, forms=forms, fwe=fwe, fwr=fwr, ppr=ppr, dedup=dedup, lf=lf)


class _PlaneClient:
    """The 'lambda client' the layer-free FunctionEngine invokes: every call goes to this plane's graph function (fn._invoke)."""

    def __init__(self, fn: Any) -> None:
        self.fn = fn

    def invoke(self, FunctionName: str, InvocationType: str, Payload: bytes) -> Dict[str, Any]:
        try:
            body = self.fn._invoke(json.loads(Payload))
        except Exception as exc:  # noqa: BLE001 - the engine classifies a function error from its text, as it does for a real invoke
            text = getattr(exc, "error_message", None) or str(exc)
            return {"FunctionError": "Unhandled", "Payload": io.BytesIO(json.dumps({"errorType": type(exc).__name__, "errorMessage": text}).encode())}
        return {"Payload": io.BytesIO(json.dumps(body, default=str).encode())}


def make_repo(m: types.SimpleNamespace, fn: Any) -> Any:
    """A repository over a FunctionEngine for the readers, without io-kit's layer (not installed where this script runs): the same engine class and the
    same session the readers get in production."""
    gr = m.gr
    engine = gr.FunctionEngine(fn.name, fn.graph, client=_PlaneClient(fn))

    class PlaneRepo(gr.GraphRepository):
        engine_name = "falkordb"

        def __init__(self, eng: Any) -> None:  # noqa: D107
            self.engine = eng

        def session(self, **kwargs: Any) -> Any:
            return gr._FunctionSession(self.engine)

        def query(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> List[Any]:
            params = dict(parameters or {})
            params.update(kwargs)
            return self.engine.query(query, params, read_only=True)

        def flush(self) -> None:
            return None

    return PlaneRepo(engine)


# ---------------------------------------------------------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------------------------------------------------------
def node_props(v: Any) -> Dict[str, Any]:
    """The property map of a typed node value of the function, or of a reader's node dict."""
    if isinstance(v, dict) and v.get("$graph") == "node":
        return dict(v.get("properties") or {})
    return dict(v) if isinstance(v, dict) else {}


def nkey(props: Dict[str, Any]) -> str:
    rid = props.get("record_id")
    if isinstance(rid, str) and rid:
        return rid.split("#", 1)[-1]
    pid = props.get("project_id")
    return f"project:{pid}" if pid else ""


def compare_sets(expected: Iterable[Any], got: Iterable[Any]) -> Dict[str, Any]:
    e, g = set(expected), set(got)
    return {"equal": e == g, "expected": len(e), "got": len(g), "only_expected": sorted(map(str, e - g))[:MAX_IDS_SHOWN], "only_got": sorted(map(str, g - e))[:MAX_IDS_SHOWN]}


def compare_limited(expected: Iterable[Any], got: Iterable[Any], limit: int) -> Dict[str, Any]:
    """A LIMIT without a total order: every returned row is an expected row, and the count is min(limit, expected)."""
    e, g = set(expected), set(got)
    ok = g <= e and len(g) == min(limit, len(e))
    return {"equal": ok, "expected": len(e), "got": len(g), "limit": limit, "outside_expected": sorted(map(str, g - e))[:MAX_IDS_SHOWN]}


def entry(statement: str, function: str, compared_with: str, cases: int, differing: List[str], rows: int, reason: str = "", **extra: Any) -> Dict[str, Any]:
    """A case whose expected set is EMPTY (and the answer empty) proves nothing: it is named empty and never counted equal. A read whose every case is empty
    is not equal either: result "empty"."""
    empty = list(extra.get("empty_cases") or [])
    compared = cases - len(empty)
    out = {"statement": statement, "function": function, "compared_with": compared_with, "cases": cases, "equal": compared > 0 and not differing,
           "rows": rows, "reason": reason}
    if empty:
        out["cases_with_rows"] = compared
    if differing:
        out["differing"] = differing[:MAX_IDS_SHOWN]
    if cases and compared <= 0 and not differing:
        out["result"] = "empty"
        out["reason"] = (reason + "; " if reason else "") + "EMPTY: the expected set is empty in every case, so this proves nothing; not counted equal"
    out.update(extra)
    if "empty_cases" in out:
        out["empty_cases"] = out["empty_cases"][:MAX_IDS_SHOWN]
    return out


def not_run_entry(statement: str, function: str, compared_with: str, reason: str) -> Dict[str, Any]:
    return {"statement": statement, "function": function, "compared_with": compared_with, "cases": 0, "equal": None, "rows": 0, "reason": "not run: " + reason}


def _exc_text(exc: BaseException, with_text: bool = True) -> str:
    """A failure as a type and the engine's own message head (before errCtx, which repeats the parameters); a keyword read names the type alone (its
    parameters are titles)."""
    head = str(getattr(exc, "error_message", None) or exc).split(", errCtx:", 1)[0]
    return type(exc).__name__ + (": " + head[:120] if with_text else "")


def string_constants(path: str, func: str) -> List[str]:
    """Every string constant of one function of a source file (adjacent literals are one constant): how a text built inside a reader's function is taken
    from the reader's own code."""
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == func:
            return [c.value for c in ast.walk(node) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
    raise LookupError(f"no function {func} in {path}")


def constant_containing(path: str, func: str, needle: str) -> str:
    found = [c for c in string_constants(path, func) if needle in c]
    if not found:
        raise LookupError(f"no string constant with {needle!r} in {func}")
    return found[0]


class Ctx:
    """What every case needs."""

    def __init__(self, fn: Any, m: types.SimpleNamespace, listed: Dict[str, Dict[str, Any]], canon: Any, execute: Callable[[str, Dict[str, Any]], Tuple[List[str], List[Dict[str, Any]]]],
                 forms_text: Callable[[Dict[str, Any]], str], anchors: List[str], deadline: float, graph: Any = None,
                 clock: Callable[[], float] = time.monotonic, memory_ok: Optional[Callable[[], Tuple[bool, str]]] = None,
                 extras: Optional[Dict[str, Any]] = None) -> None:
        self.fn, self.m, self.listed, self.canon, self.execute, self.forms_text = fn, m, listed, canon, execute, forms_text
        self.extras = dict(extras or {})
        self.details: List[Dict[str, Any]] = []                  # per differing case: counts and up to 10 ids of each side (see run_extras)
        self.dropped: Dict[str, int] = {}                        # nodes without a record id, by label, dropped by the reader by design
        self.dropped_total = 0
        self.empty: List[str] = []                               # cases whose expected set was empty (proves nothing)
        self.counts: Dict[str, int] = {}                         # named counts a read reports (for example matches that came without the _match mark)
        self.fill_anchors: List[str] = []                        # more anchors, tried only while fewer than 3 cases have rows
        self.anchors, self.deadline, self.graph, self.clock = anchors, deadline, graph, clock
        self.memory_ok = memory_ok or (lambda: (True, ""))
        self.repo = make_repo(m, fn)
        self.lf = m.lf

    def out_of_time(self) -> bool:
        return self.clock() > self.deadline

    def guard(self) -> str:
        """'' when a read may start, else the reason it was not."""
        if self.out_of_time():
            return f"the block passed its {BLOCK_BUDGET_S:.0f} s budget"
        ok, why = self.memory_ok()
        return "" if ok else why


def _run_per_anchor(ctx: Ctx, work: Callable[[str], Optional[Dict[str, Any]]], with_text: bool = True, fill: bool = False) -> Tuple[int, List[str], int, str]:
    """work(anchor) -> {"equal": bool, "rows": n, "empty": bool?, "detail": {...}?, "dropped": {...}?, "counts": {...}?} or None (skipped). With ``fill`` further anchors
    (ctx.fill_anchors) are tried while fewer than 3 cases had rows: a read that is empty on the first anchors must not be called equal. Returns (cases,
    differing anchors, rows, stop reason)."""
    cases, differing, rows, stop = 0, [], 0, ""
    ctx.details, ctx.dropped, ctx.dropped_total, ctx.empty, ctx.counts = [], {}, 0, [], {}
    with_rows = 0
    queue_ = list(ctx.anchors)
    fill_queue = list(ctx.fill_anchors) if fill else []
    while queue_ or (fill_queue and with_rows < 3):
        a = queue_.pop(0) if queue_ else fill_queue.pop(0)
        stop = ctx.guard()
        if stop:
            break
        try:
            res = work(a)
        except Exception as exc:  # noqa: BLE001 - an engine or reader failure is a result, named by type
            cases += 1
            differing.append(f"{a}: {_exc_text(exc, with_text)}")
            continue
        if res is None:
            continue
        cases += 1
        rows += int(res.get("rows", 0))
        for label, n in (res.get("dropped") or {}).items():       # nodes without a record id: the reader drops them by design, counted here, never silently
            ctx.dropped[label] = ctx.dropped.get(label, 0) + n
            ctx.dropped_total += n
        for name, n in (res.get("counts") or {}).items():
            ctx.counts[name] = ctx.counts.get(name, 0) + n
        if res.get("empty") and res.get("equal"):
            ctx.empty.append(a)
        elif res.get("equal"):
            with_rows += 1
        if not res.get("equal"):
            differing.append(a)
            if res.get("detail") and len(ctx.details) < MAX_IDS_SHOWN:
                ctx.details.append(dict(res["detail"], anchor=a))
    return cases, differing, rows, stop


def run_extras(ctx: "Ctx") -> Dict[str, Any]:
    """The counts every differing case names (expected, got, up to 10 record ids of each side) and the nodes the reader drops by design, by label."""
    out: Dict[str, Any] = {}
    if getattr(ctx, "details", None):
        out["details"] = ctx.details
    if getattr(ctx, "empty", None):
        out["empty_cases"] = list(ctx.empty)
    if getattr(ctx, "counts", None):
        out["counts"] = dict(ctx.counts)
    if getattr(ctx, "dropped_total", 0):
        out["dropped_by_reader_by_design"] = {"nodes_without_record_id": ctx.dropped_total, "by_label": dict(sorted(ctx.dropped.items())),
                                              "why": "the reader keeps a neighbour only when it has a record id (graph_query_api lambda_function: _query_neighbors, _query_keyword); "
                                                     "they are left out of the comparison and counted here"}
    return out


def set_detail(expected: Iterable[Any], got: Iterable[Any], **more: Any) -> Dict[str, Any]:
    e, g = set(expected), set(got)
    return dict({"expected": len(e), "got": len(g), "only_expected": sorted(map(str, e - g))[:MAX_IDS_SHOWN], "only_got": sorted(map(str, g - e))[:MAX_IDS_SHOWN]}, **more)


def split_by_record(nodes: Iterable[Dict[str, Any]], labels_of: Callable[[Dict[str, Any]], List[str]]) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, int]]:
    """(record nodes by key, count of nodes without a record id by label): a Project node has a project id and no record id."""
    rec: Dict[str, Dict[str, Any]] = {}
    none: Dict[str, int] = {}
    for n in nodes:
        props = n if "record_id" in n or "project_id" in n else node_props(n)
        rid = props.get("record_id")
        if isinstance(rid, str) and rid:
            rec[nkey(props)] = props
        else:
            lab = ",".join(sorted(labels_of(n))) or "(no label)"
            none[lab] = none.get(lab, 0) + 1
    return rec, none


# ---------------------------------------------------------------------------------------------------------------------------
# part 1: the reader's own answer against the listed FalkorDB text, same key
# ---------------------------------------------------------------------------------------------------------------------------
def case_traversal(ctx: Ctx) -> List[Dict[str, Any]]:
    out = []
    for sid in ("R01", "R13", "R14", "R15"):
        stmt = ctx.listed[sid]
        text = ctx.forms_text(stmt)
        etype, depth = re.search(r"\[:([A-Z_|]+)\*1\.\.(\d+)\]", text).groups()
        direction = "both" if "-(related)" in text else ("down" if "(child)-[" in text else "up")
        weight = re.search(r">= ([0-9.]+)", text)

        def work(a: str, text: str = text, etype: str = etype, depth: str = depth, direction: str = direction, weight: Any = weight) -> Dict[str, Any]:
            _, rows = ctx.execute(text, {"record_id": a, "project_id": PROJECT})
            ref = {nkey(node_props(r["n"])) for r in rows}
            params = {"record_id": a, "depth": depth, "direction": direction, "edge_type": etype}
            if weight:
                params["min_weight"] = weight.group(1)
            ans = ctx.lf._query_traversal(ctx.repo, PROJECT, params)
            if "error" in ans:
                raise RuntimeError("the reader refused: " + str(ans["error"])[:80])
            got = {nkey(n) for n in ans["nodes"]}
            if ans.get("truncated"):
                return {"equal": got <= ref, "rows": len(got), "detail": set_detail(ref, got, cut=True)}        # a cut answer can only be a subset: not claimed equal
            return {"equal": got == ref, "rows": len(got), "detail": set_detail(ref, got), "empty": not ref}

        cases, differing, rows, stop = _run_per_anchor(ctx, work, fill=True)
        out.append(entry(sid, "graph_query_api._query_traversal", "the listed FalkorDB text, nodes by record id", cases, differing, rows,
                         "the reader walks engine ids, then reads the nodes by id in chunks; the listed text returns the nodes" + (f"; stopped: {stop}" if stop else ""),
                         **run_extras(ctx)))
    return out


def _labels_of(n: Any) -> List[str]:
    """Labels of a typed node value of the function, or of a reader's node dict (_labels), or of a keys row (labels)."""
    if isinstance(n, dict):
        return list(n.get("labels") or n.get("_labels") or [])
    return []


def case_keyword(ctx: Ctx) -> List[Dict[str, Any]]:
    out = []
    titles: Dict[str, Any] = {}
    for a in ctx.anchors:
        _, rows = ctx.execute(ctx.listed[ctx.canon.TITLE_STATEMENT]["statement"], {"project_id": PROJECT, "rid": a})
        titles[a] = rows[0].get("title") if rows else None
    for sid, rtype in (("R04", "task"), ("R17", "")):
        stmt = ctx.listed[sid]
        text = ctx.forms_text(stmt)

        def work(a: str, text: str = text, rtype: str = rtype) -> Dict[str, Any]:
            query = titles.get(a) or a
            _, rows = ctx.execute(text, {"project_id": PROJECT, "search_query": query, "limit": ctx.canon.LIMIT_ALL})
            # RECORD NODES ONLY are compared: a node without a record id (the Project node has a project id and none) is dropped by the reader by design
            # (graph_query_api _query_keyword keeps a neighbour only with a record id); those are counted by label, never silently
            m_rec, m_none = split_by_record([r["n"] for r in rows], _labels_of)
            n_rec, n_none = split_by_record([x for r in rows for x in (r.get("neighbors") or []) if x is not None], _labels_of)
            dropped: Dict[str, int] = dict(n_none)
            for lab, c in m_none.items():
                dropped["match:" + lab] = c
            ref_matches = set(m_rec)
            ref_all = ref_matches | set(n_rec)
            ans = ctx.lf._query_keyword(ctx.repo, PROJECT, {"query": query, "record_type": rtype})
            if "error" in ans:
                raise RuntimeError("the reader refused")
            got_m = {nkey(n) for n in ans["nodes"] if n.get("_match") and n.get("record_id")}
            got_all = {nkey(n) for n in ans["nodes"] if n.get("record_id")}
            # a match already listed as an EARLIER match's neighbour is skipped by the reader's 'seen' test and never gets the _match mark (the Neo4j loop does the same):
            # the _match set is not required to equal the reference matches. Required: every marked node is a reference match; every reference match is in the answer,
            # marked or not; all record nodes returned are the matches and their neighbours. The matches that came without the mark are counted.
            unmarked = (ref_matches & got_all) - got_m
            match_rows = len(ref_matches) + sum(m_none.values())
            if match_rows > KEYWORD_CAP:
                # over the cap: a subset that says it is cut; the matches present (marked or not) number at least 100 less the rows without a record id
                lo = KEYWORD_CAP - sum(m_none.values())
                ok = got_m <= ref_matches and got_all <= ref_all and bool(ans.get("truncated")) and lo <= len(ref_matches & got_all)
            elif ans.get("truncated"):
                ok = got_m <= ref_matches and got_all <= ref_all
            else:
                ok = got_m <= ref_matches and ref_matches <= got_all and got_all == ref_all
            detail = set_detail(ref_all, got_all, matches_expected=len(ref_matches), matches_marked=len(got_m), matches_without_mark=len(unmarked), match_rows=match_rows,
                                reader_says_truncated=bool(ans.get("truncated")), only_expected_matches=sorted(ref_matches - got_all)[:MAX_IDS_SHOWN],
                                marked_but_not_a_match=sorted(got_m - ref_matches)[:MAX_IDS_SHOWN])
            return {"equal": ok, "rows": len(got_all), "detail": detail, "dropped": dropped, "counts": {"matches_without_mark": len(unmarked)}, "empty": not ref_all}

        cases, differing, rows, stop = _run_per_anchor(ctx, work, with_text=False, fill=True)
        out.append(entry(sid, "graph_query_api._query_keyword", "the listed FalkorDB text, matches and their neighbours, record nodes only", cases, differing, rows,
                         "the reader walks engine ids, then reads the nodes by id in chunks; over 100 match rows it must cut and say so (the count may be short by the matches "
                         "without a record id)" + (f"; stopped: {stop}" if stop else ""), **run_extras(ctx)))
    return out


def case_neighbors(ctx: Ctx) -> List[Dict[str, Any]]:
    walk, keys_text = ctx.extras["NEIGHBOR_WALK"], ctx.extras["NEIGHBOR_NODE_KEYS"]     # the plane's own two-step walk of the listed R02 form

    def work(a: str) -> Dict[str, Any]:
        _, rows = ctx.execute(walk, {"record_id": a, "project_id": PROJECT, "limit": ctx.canon.LIMIT_ALL})
        ids = [int(r["nid"]) for r in rows]
        krows: List[Dict[str, Any]] = []
        for i in range(0, len(ids), 500):
            _, part = ctx.execute(keys_text, {"ids": ids[i:i + 500]})
            krows.extend(part)
        # RECORD NODES ONLY: a neighbour without a record id (the Project node) is dropped by the reader by design (_query_neighbors keeps one only with a
        # record id); counted by label, never silently. The walk's rows (neighbours, the start itself when a cycle returns it) are what the cap counts.
        ref_rec, none = split_by_record(krows, _labels_of)
        start_in_walk = a in ref_rec
        ans = ctx.lf._query_neighbors(ctx.repo, PROJECT, {"record_id": a, "depth": "2"})
        if "error" in ans:
            raise RuntimeError("the reader refused")
        got = {nkey(n) for n in ans["nodes"] if n.get("record_id")} - {a}
        ref_n = set(ref_rec) - {a}
        walk_rows = len(ids)
        if walk_rows > KEYWORD_CAP:
            # cut at 100 rows ordered by distance only: a subset of record nodes that says it is cut; the count is 100 less the rows that are not returned as records
            lo = KEYWORD_CAP - (sum(none.values()) + (1 if start_in_walk else 0))
            ok = got <= ref_n and bool(ans.get("truncated")) and lo <= len(got) <= KEYWORD_CAP
        else:
            ok = got == ref_n
        detail = set_detail(ref_n, got, walk_rows=walk_rows, reader_says_truncated=bool(ans.get("truncated")), start_in_walk=start_in_walk,
                            without_record_id=sum(none.values()))
        return {"equal": ok, "rows": len(got), "detail": detail, "dropped": dict(none), "empty": not ref_n and not none}

    cases, differing, rows, stop = _run_per_anchor(ctx, work, fill=True)
    return [entry("R02", "graph_query_api._query_neighbors", "the plane's two-step walk of the listed form (ids, then nodes by id), record nodes only", cases, differing, rows,
                  "over 100 neighbour rows: a subset of record nodes that says it is cut, 100 less the rows without a record id (and the start when the walk returns it) to 100; "
                  "which equally near neighbours are kept is not claimed" + (f"; stopped: {stop}" if stop else ""), **run_extras(ctx))]


def case_paged(ctx: Ctx) -> List[Dict[str, Any]]:
    out = []
    m, lf = ctx.m, ctx.lf
    engine = ctx.repo.engine
    # R11: the reader's flow weights (paged by relationship id) against the listed FalkorDB form's count of the same pattern
    try:
        stop = ctx.guard()
        if stop:
            raise TimeoutError(stop)
        stmt = ctx.listed["R11"]
        _, rows = ctx.execute(ctx.forms_text(stmt), {"project_id": PROJECT})
        listed_total = int(rows[0]["total"]) if rows and "total" in rows[0] else len(rows)
        res = m.fwe.compute_from_engine(engine, PROJECT)
        got = int(res["flow_weight_edge_count"])
        out.append(entry("R11", "flow_weight_entropy.compute_from_engine", "the listed FalkorDB form (one aggregate count of the pattern)", 1,
                         [] if got == listed_total else [f"count {got} against {listed_total}"], got, "the weights themselves are informative (strict reload), the count is the claim"))
    except Exception as exc:  # noqa: BLE001
        out.append(entry("R11", "flow_weight_entropy.compute_from_engine", "the listed FalkorDB form", 1, [_exc_text(exc)], 0))
    # R40: the reader's paged edge load against the listed edge read
    try:
        stop = ctx.guard()
        if stop:
            raise TimeoutError(stop)
        stmt = ctx.listed["R40"]
        text = ctx.forms_text(stmt)
        types_ = re.search(r"\[r:([A-Z_|]+)\]", text).group(1).split("|")
        prop = re.search(r"coalesce\(r\.(\w+), 1\.0\)", text).group(1)
        _, rows = ctx.execute(text, {"project_id": PROJECT})
        ref = sorted((r["src"], r["dst"], r["t"], round(float(r["fw"]), 9)) for r in rows)
        got_rows = m.ppr._load_edges_paged(engine, PROJECT, types_, prop)
        got = sorted((r[0], r[1], r[2], round(float(r[3]), 9)) for r in got_rows)
        out.append(entry("R40", "inproc_ppr._load_edges_paged", "the listed FalkorDB text, whole", 1, [] if got == ref else
                         [f"{len(set(ref) ^ set(got))} rows differ ({len(got)} against {len(ref)})"], len(got), "rows compared with their multiplicity"))
    except Exception as exc:  # noqa: BLE001
        out.append(entry("R40", "inproc_ppr._load_edges_paged", "the listed FalkorDB text", 1, [_exc_text(exc)], 0))
    # R34 to R39: the reader's paged node set of each label against the listed read
    for sid in ("R34", "R35", "R36", "R37", "R38", "R39"):
        try:
            stop = ctx.guard()
            if stop:
                raise TimeoutError(stop)
            stmt = ctx.listed[sid]
            text = ctx.forms_text(stmt)
            label = re.search(r"\(n:`(\w+)`\)", text).group(1)
            _, rows = ctx.execute(text, {"project_id": PROJECT})
            ref = {r["rid"] for r in rows}
            got = {r["rid"] for r in m.dedup._node_rows_paged(engine, label, PROJECT)}
            cmp = compare_sets(ref, got)
            out.append(entry(sid, "dedup_convergence._node_rows_paged", "the listed FalkorDB text, whole", 1, [] if cmp["equal"] else
                             [f"{len(cmp['only_expected'])}+ only in the listed read, {len(cmp['only_got'])}+ only in the paged read"] + cmp["only_expected"][:3] + cmp["only_got"][:3], len(got),
                             f"label {label}"))
        except Exception as exc:  # noqa: BLE001
            out.append(entry(sid, "dedup_convergence._node_rows_paged", "the listed FalkorDB text", 1, [_exc_text(exc)], 0))
    return out


def case_structural(ctx: Ctx) -> List[Dict[str, Any]]:
    """R41 to R43: graph_health_metrics' STRUCTURAL_STATEMENTS (column v) against the listed counts (columns total, total, isolated)."""
    with open(GHM_FILE, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    pairs: List[Tuple[str, str]] = []
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "STRUCTURAL_STATEMENTS" for t in node.targets):
            pairs = list(ast.literal_eval(node.value))
    out = []
    for (name, text), sid, col in zip(pairs, ("R41", "R42", "R43"), ("total", "total", "isolated")):
        try:
            _, a = ctx.execute(text, {})
            _, b = ctx.execute(ctx.forms_text(ctx.listed[sid]), {})
            if not a or not b:
                raise RuntimeError("the engine answered no row")
            va, vb = int(a[0]["v"]), int(b[0][col])
            out.append(entry(sid, "graph_health_metrics.STRUCTURAL_STATEMENTS", "the listed text (another column name)", 1, [] if va == vb else [f"{name}: {va} against {vb}"], 1,
                             "the key moves only by its own writes"))
        except Exception as exc:  # noqa: BLE001
            out.append(entry(sid, "graph_health_metrics.STRUCTURAL_STATEMENTS", "the listed text", 1, [_exc_text(exc)], 0))
    return out


def case_pathway(ctx: Ctx) -> List[Dict[str, Any]]:
    stmt = ctx.listed["R26"]
    text = ctx.forms_text(stmt)
    rids = list(ctx.canon.ANCHORS)

    def work(a: str) -> Dict[str, Any]:
        _, rows = ctx.execute(text, {"rid": a, "pid": PROJECT, "rids": [r for r in rids if r != a]})
        ref = {(r["etype"], r["s"], r["e"]) for r in rows}
        res = ctx.lf._reconstruct_pathway_edges(ctx.repo, PROJECT, a, [r for r in rids if r != a])
        edges = res[0] if isinstance(res, (list, tuple)) and res else []
        got = {(e.get("type"), e.get("start"), e.get("end")) for e in edges}
        return {"equal": got == ref, "rows": len(got), "detail": set_detail(ref, got), "empty": not ref}

    cases, differing, rows, stop = _run_per_anchor(ctx, work, fill=True)
    return [entry("R26", "graph_query_api._reconstruct_pathway_edges", "the listed FalkorDB form, shared columns (type, start, end)", cases, differing, rows,
                  "where several shortest paths of equal length exist an engine may pick differently between two texts (as R26); such a case is named here and not counted equal"
                  + (f"; stopped: {stop}" if stop else ""), **run_extras(ctx))]


# ---------------------------------------------------------------------------------------------------------------------------
# part 2: expected rows from the export
# ---------------------------------------------------------------------------------------------------------------------------
def _project_nodes(g: Any) -> Dict[str, Dict[str, Any]]:
    return {eid: n for eid, n in g.nodes.items() if n["properties"].get("project_id") == PROJECT}


def _real(n: Dict[str, Any]) -> bool:
    return not n["properties"].get("is_placeholder")


def expected_vertices_by_query(g: Any, q: str, limit: int) -> List[str]:
    """_laplacian_select_vertices, vertex_set_query: title or record id contains the query, not a placeholder, ordered by record id."""
    ql, qu = q.lower(), q.upper()
    rids = {n["properties"]["record_id"] for n in _project_nodes(g).values()
            if _real(n) and isinstance(n["properties"].get("record_id"), str)
            and (ql in str(n["properties"].get("title") or "").lower() or qu in n["properties"]["record_id"])}
    return sorted(rids)[:limit]


def expected_explicit_vertices(g: Any, ids: Sequence[str], limit: int) -> List[str]:
    want = set(ids)
    return sorted({n["properties"]["record_id"] for n in _project_nodes(g).values()
                   if _real(n) and n["properties"].get("record_id") in want})[:limit]


def _pair_rels(g: Any, etypes: Optional[Set[str]] = None) -> List[Tuple[str, str, str]]:
    """(type, start record id, end record id) of every relationship between two project records."""
    out = []
    for r in g.rels:
        a, b = g.nodes[r["start"]]["properties"], g.nodes[r["end"]]["properties"]
        if a.get("project_id") == PROJECT and b.get("project_id") == PROJECT and a.get("record_id") and b.get("record_id") and (etypes is None or r["type"] in etypes):
            out.append((r["type"], a["record_id"], b["record_id"]))
    return out


def expected_giant_component(g: Any, limit: int) -> Dict[str, Any]:
    """_laplacian_giant_component_sample over the export: the seed is the non-placeholder record with the most relationships to non-placeholder records (ties by
    record id); the component is walked level by level, each level sorted; the first ``limit`` ids in that order."""
    deg: Dict[str, int] = {}
    adj: Dict[str, Set[str]] = {}
    for r in g.rels:
        na, nb = g.nodes[r["start"]], g.nodes[r["end"]]
        a, b = na["properties"], nb["properties"]
        if not (a.get("project_id") == PROJECT and b.get("project_id") == PROJECT and _real(na) and _real(nb) and a.get("record_id") and b.get("record_id")):
            continue
        for x, y in ((a["record_id"], b["record_id"]), (b["record_id"], a["record_id"])):
            deg[x] = deg.get(x, 0) + 1
            adj.setdefault(x, set()).add(y)
            if r["start"] == r["end"]:
                break
    if not deg:
        return {"ids": [], "component_size": 0}
    seed = sorted(deg, key=lambda k: (-deg[k], k))[0]
    order, seen, frontier = [seed], {seed}, [seed]
    while frontier:
        found: Set[str] = set()
        for a in frontier:
            for b in adj.get(a, ()):
                if b not in seen:
                    found.add(b)
        frontier = sorted(found)
        seen.update(frontier)
        order.extend(frontier)
    return {"ids": order[:limit], "component_size": len(order)}


def expected_hub_vertices(g: Any, hub: str, k: int = 30) -> List[str]:
    """The ids of the induced-edge reads: one well connected record and up to ``k`` of its direct neighbours (project records, not placeholders, by record id),
    so the expected set is NOT empty by construction."""
    starts = [e for e, n in _project_nodes(g).items() if n["properties"].get("record_id") == hub]
    near: Set[str] = set()
    for e in starts:
        for i in g.adj.get(e, ()):
            r = g.rels[i]
            other = r["end"] if r["start"] == e else r["start"]
            n = g.nodes[other]
            rid = n["properties"].get("record_id")
            if rid and rid != hub and n["properties"].get("project_id") == PROJECT and _real(n):
                near.add(rid)
    return sorted({hub} | set(sorted(near)[:k]))


def expected_induced_pairs(g: Any, ids: Sequence[str], etypes: Optional[Set[str]] = None) -> Set[Tuple[str, str]]:
    """The undirected pairs (a, b) of the DISTINCT induced read: any relationship between two of the ids."""
    want = set(ids)
    out: Set[Tuple[str, str]] = set()
    for t, a, b in _pair_rels(g, etypes):
        if a in want and b in want:
            out.add((a, b))
            out.add((b, a))
    return out


def expected_sheaf(g: Any, anchor: Optional[str]) -> Dict[str, Any]:
    """Nodes (not Project) of the vertex query: the anchor and everything within three relationships of it that belongs to the project; else every project
    record. Edges: the directed relationships between two of them (one row per relationship)."""
    nodes = _project_nodes(g)
    if anchor:
        starts = [e for e, n in nodes.items() if n["properties"].get("record_id") == anchor]
        dist: Dict[str, int] = {e: 0 for e in starts}
        frontier = list(starts)
        for d in (1, 2, 3):
            nxt = []
            for e in frontier:
                for i in g.adj.get(e, ()):
                    r = g.rels[i]
                    other = r["end"] if r["start"] == e else r["start"]
                    if other not in dist:
                        dist[other] = d
                        nxt.append(other)
            frontier = nxt
        eids = {e for e in dist if e in nodes}
    else:
        eids = set(nodes)
    rids = {nodes[e]["properties"]["record_id"] for e in eids
            if "Project" not in nodes[e]["labels"] and isinstance(nodes[e]["properties"].get("record_id"), str)}
    return {"record_ids": rids, "rels": [t for t in _pair_rels(g) if t[1] in rids and t[2] in rids]}


def expected_relationship_types(g: Any) -> Set[str]:
    return {r["type"] for r in g.rels}


def expected_keyword_rows(g: Any, indexed_labels: Sequence[str]) -> List[Tuple[Any, ...]]:
    out = []
    want = set(indexed_labels)
    for n in g.nodes.values():
        p = n["properties"]
        if p.get("record_id") is not None and want & set(n["labels"]):
            out.append((p.get("record_id"), p.get("project_id"), tuple(sorted(n["labels"])), p.get("title"), p.get("intent"), p.get("description"), p.get("updated_at")))
    return sorted(out, key=lambda t: tuple("" if x is None else str(x) for x in t))


def expected_pending_cycle(g: Any, label: str, name: str) -> Dict[str, Any]:
    metas = [n for n in g.nodes.values() if label in n["labels"] and n["properties"].get("name") == name]
    return {"nodes": len(metas), "pending": metas[0]["properties"].get("pending_cycle_epoch_ms") if metas else None}


def _anchor_queries(ctx: Ctx) -> List[str]:
    """Search words for the vertex-by-query read: a record id with its last character removed (matches itself and its siblings)."""
    return [a[:-1] for a in ctx.anchors]


def case_laplacian(ctx: Ctx) -> List[Dict[str, Any]]:
    g, lf = ctx.graph, ctx.lf
    limit = lf.LAPLACIAN_MAX_VERTICES
    out = []
    qs = _anchor_queries(ctx)
    cases, differing, rows, empty = 0, [], 0, []
    for q in qs:
        stop = ctx.guard()
        if stop:
            break
        cases += 1
        try:
            got = lf._laplacian_select_vertices(ctx.repo, PROJECT, {"vertex_set_query": q, "limit": str(limit)})["ids"]
            exp = expected_vertices_by_query(g, q, limit)
            rows += len(got)
            if sorted(got) != exp:
                differing.append(f"{q}: expected {len(exp)}, got {len(got)}; only expected {sorted(set(exp) - set(got))[:MAX_IDS_SHOWN]}, only got {sorted(set(got) - set(exp))[:MAX_IDS_SHOWN]}")
            elif not exp:
                empty.append(q)
        except Exception as exc:  # noqa: BLE001
            differing.append(f"{q}: {_exc_text(exc)}")
    out.append(entry("laplacian vertex selection by query", "graph_query_api._laplacian_select_vertices", "the export: records whose title or id contains the words, by record id", cases, differing, rows,
                     "title words are not shown; the anchors' record ids minus the last character are used", empty_cases=empty))
    stop = ctx.guard()
    cases, differing, empty = 0, [], []
    if not stop:
        cases += 1
        try:
            got = lf._laplacian_select_vertices(ctx.repo, PROJECT, {"record_ids": ",".join(ctx.anchors), "limit": str(limit)})["ids"]
            exp = expected_explicit_vertices(g, ctx.anchors, limit)
            if sorted(got) != exp:
                differing.append(f"explicit ids: expected {len(exp)}, got {len(got)}; only expected {sorted(set(exp) - set(got))[:MAX_IDS_SHOWN]}, only got {sorted(set(got) - set(exp))[:MAX_IDS_SHOWN]}")
            elif not exp:
                empty.append("explicit ids")
        except Exception as exc:  # noqa: BLE001
            differing.append(_exc_text(exc))
    out.append(entry("laplacian vertex selection, explicit ids", "graph_query_api._laplacian_select_vertices", "the export", cases, differing, len(ctx.anchors), empty_cases=empty))
    # the hop reads (whole and paged) through the giant component sample
    cases, differing, empty, nrows, per_case = 0, [], [], 0, []
    for lim in (limit, 50):
        if ctx.guard():
            break
        cases += 1
        try:
            got = lf._laplacian_giant_component_sample(ctx.repo, PROJECT, lim)
            exp = expected_giant_component(g, lim)
            nrows += len(exp["ids"])
            per_case.append({"limit": lim, "sample_size_expected": len(exp["ids"]), "component_size_expected": exp["component_size"],
                             "sample_size_got": len(got["ids"]) if got else None, "component_size_got": got["component_size"] if got else None})
            if got is None or got["ids"] != exp["ids"] or got["component_size"] != exp["component_size"]:
                differing.append(f"limit {lim}: expected {len(exp['ids'])} ids of a component of {exp['component_size']}, got {len(got['ids']) if got else None} of {got['component_size'] if got else None}")
            elif not exp["ids"]:
                empty.append(f"limit {lim}")
        except Exception as exc:  # noqa: BLE001
            differing.append(_exc_text(exc))
    out.append(entry("laplacian seed and hop reads (giant component sample)", "graph_query_api._laplacian_giant_component_sample", "the export: seed by degree, levels walked in order", cases, differing, nrows,
                     "the order of the sample is part of the claim", empty_cases=empty, per_case=per_case))
    # the induced edge reads: the reader's own text, taken from its function
    path = os.path.join(GQA_DIR, "lambda_function.py")
    for label, etypes in (("with edge types", {"RELATED_TO", "CHILD_OF"}), ("without edge types", None)):
        if ctx.guard():
            out.append(not_run_entry(f"laplacian induced edges, {label}", "graph_query_api._query_laplacian", "the export", ctx.guard()))
            continue
        try:
            texts = [c for c in string_constants(path, "_query_laplacian") if "AS s, b.record_id AS t" in c or "RETURN DISTINCT a.record_id AS s" in c]
            text = next(c for c in texts if ("type(r) IN $etypes" in c) == bool(etypes))
            ids = expected_hub_vertices(g, ctx.anchors[0])           # the best connected anchor and some of its direct neighbours: joined by construction
            params: Dict[str, Any] = {"project_id": PROJECT, "ids": ids}
            if etypes:
                params["etypes"] = sorted(etypes)
            _, rows_ = ctx.execute(text, params)
            got = {(r["s"], r["t"]) for r in rows_}
            exp = expected_induced_pairs(g, ids, etypes)
            cmp = compare_sets(exp, got)
            out.append(entry(f"laplacian induced edges, {label}", "graph_query_api._query_laplacian", "the export: pairs of records joined by a relationship (the best connected anchor and its direct neighbours)", 1,
                             [] if cmp["equal"] else [f"expected {cmp['expected']} pairs, got {cmp['got']}; only expected {cmp['only_expected']}, only got {cmp['only_got']}"], len(got),
                             f"{len(ids)} ids", empty_cases=[] if exp else [ctx.anchors[0]]))
        except Exception as exc:  # noqa: BLE001
            out.append(entry(f"laplacian induced edges, {label}", "graph_query_api._query_laplacian", "the export", 1, [_exc_text(exc)], 0))
    return out


def case_sheaf(ctx: Ctx) -> List[Dict[str, Any]]:
    g, lf = ctx.graph, ctx.lf
    captured: Dict[str, Any] = {}

    def compute(nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]], embedding_dim: int = 1) -> Dict[str, Any]:
        captured["nodes"], captured["edges"] = nodes, edges
        return {"h1_dim": 0, "h1_structural": 0, "betti_1": 0, "embedding_dim": embedding_dim, "node_count": len(nodes), "edge_count": len(edges),
                "incidence_rank": 0, "inconsistency_nodes": [], "inconsistency_edges": [], "computation_ms": 0}

    saved = lf._sheaf_cohomology
    lf._sheaf_cohomology = types.SimpleNamespace(compute_sheaf_h1=compute)      # only the rows the reader read are wanted, not the algebra
    out = []
    try:
        cases, differing, rows, empty = 0, [], 0, []
        for a in list(ctx.anchors) + [None]:
            if ctx.guard():
                break
            cases += 1
            try:
                captured.clear()
                lf._query_sheaf_cohomology(ctx.repo, PROJECT, {"vertex_set_query": a} if a else {})
                exp = expected_sheaf(g, a)
                got_ids = {n["record_id"] for n in captured.get("nodes", [])}
                got_edges = {(e["type"], e["start"], e["end"]) for e in captured.get("edges", [])}
                rows += len(got_ids) + len(got_edges)
                total = len(exp["record_ids"])
                if total <= lf.MAX_RESULTS:
                    ok_n = got_ids == exp["record_ids"]
                    exp_edges = [t for t in exp["rels"]]
                    ok_e = (len(captured.get("edges", [])) == min(len(exp_edges), lf.MAX_RESULTS * 10)
                            and got_edges <= set(exp_edges))
                else:
                    ok_n = got_ids <= exp["record_ids"] and len(got_ids) == lf.MAX_RESULTS      # a LIMIT without an order: a valid subset of the right size
                    ok_e = got_edges <= set(exp["rels"])
                if not (ok_n and ok_e):
                    differing.append(f"{a or '(whole project)'}: nodes expected {total}, got {len(got_ids)}; edges expected {len(exp['rels'])}, got {len(captured.get('edges', []))}")
                elif not total:
                    empty.append(a or "(whole project)")
            except Exception as exc:  # noqa: BLE001
                differing.append(f"{a or '(whole project)'}: {_exc_text(exc)}")
        out.append(entry("sheaf vertex-set node read and induced edge read", "graph_query_api._query_sheaf_cohomology", "the export: records within three relationships of the anchor; subset and count where a LIMIT cuts", cases, differing, rows,
                         "node ids 100 at most and edge rows 1000 at most; under the cap the sets are equal", empty_cases=empty))
    finally:
        lf._sheaf_cohomology = saved
    return out


def case_allowlist(ctx: Ctx) -> List[Dict[str, Any]]:
    lf = ctx.lf
    try:
        lf._PATH_ALLOWLIST_CACHE.clear()
        got = set(lf._path_edge_allowlist(ctx.repo))
        project_types = set(ctx.m.gr.PROJECT_EDGE_TYPES)
        exp = expected_relationship_types(ctx.graph) - project_types
        cmp = compare_sets(exp, got)
        return [entry("path relationship type allowlist (the two type reads)", "graph_query_api._path_edge_allowlist", "the export: every type present, less the Project types", 1,
                      [] if cmp["equal"] else [f"only in the export: {cmp['only_expected']}", f"only on FalkorDB: {cmp['only_got']}"], len(got),
                      "FalkorDB lists the types it holds; a type that no relationship of the export uses would show as only on FalkorDB")]
    except Exception as exc:  # noqa: BLE001
        return [entry("path relationship type allowlist", "graph_query_api._path_edge_allowlist", "the export", 1, [_exc_text(exc)], 0)]
    finally:
        lf._PATH_ALLOWLIST_CACHE.clear()


def _canon_text(v: Any) -> Any:
    return None if v is None else str(v)


def case_keyword_load(ctx: Ctx) -> List[Dict[str, Any]]:
    lf = ctx.lf
    try:
        stop = ctx.guard()
        if stop:
            return [not_run_entry("keyword index load (whole and paged)", "graph_query_api._kw_load_rows", "the export", stop)]
        rows = lf._kw_load_rows(ctx.repo)
        got = sorted(((r["rid"], r["project_id"], tuple(sorted(r["labels"] or [])), r["title"], r["intent"], r["description"], r["updated_at"]) for r in rows),
                     key=lambda t: tuple("" if x is None else str(x) for x in t))
        exp = expected_keyword_rows(ctx.graph, lf._keyword_scorer.INDEXED_LABELS)
        got_n = [tuple(_canon_text(x) if not isinstance(x, tuple) else x for x in t) for t in got]
        exp_n = [tuple(_canon_text(x) if not isinstance(x, tuple) else x for x in t) for t in exp]
        bad = [t[0] for t in set(exp_n) ^ set(got_n)]
        return [entry("keyword index load (whole and paged)", "graph_query_api._kw_load_rows", "the export: one row per indexed record, the six fields", 1,
                      [] if got_n == exp_n else [f"{len(exp_n)} expected, {len(got_n)} got"] + sorted(map(str, set(bad)))[:MAX_IDS_SHOWN], len(got_n),
                      "paged by engine id: compared as a set of rows by record id, never by page boundary; no field value is shown")]
    except Exception as exc:  # noqa: BLE001
        return [entry("keyword index load (whole and paged)", "graph_query_api._kw_load_rows", "the export", 1, [_exc_text(exc, False)], 0)]


def case_pending_cycle(ctx: Ctx) -> List[Dict[str, Any]]:
    m = ctx.m
    try:
        label, name = m.fwr.FLOW_WEIGHT_META_LABEL, m.fwr.FLOW_WEIGHT_META_NAME
        text = f"MATCH (m:{label} {{name: $name}}) " + m.forms.PENDING_CYCLE_READ
        _, rows = ctx.execute(text, {"name": name})
        exp = expected_pending_cycle(ctx.graph, label, name)
        got = rows[0].get("pending") if rows else None
        ok = (len(rows) == exp["nodes"] or (exp["nodes"] == 0 and not rows)) and (got == exp["pending"] or (got is None and exp["pending"] is None))
        return [entry("flow-weight pending cycle read", "flow_weight_refresh (PENDING_CYCLE_READ)", "the raw export: the meta node and its pending_cycle_epoch_ms", 1,
                      [] if ok else [f"meta nodes {exp['nodes']} expected, {len(rows)} rows"], len(rows),
                      "the meta node has no record id, so the export model drops it: it is read from the raw rows; absent in both is equal")]
    except Exception as exc:  # noqa: BLE001
        return [entry("flow-weight pending cycle read", "flow_weight_refresh", "the raw export", 1, [_exc_text(exc)], 0)]


def _f32(x: Any) -> Any:
    import struct

    return struct.unpack("f", struct.pack("f", float(x)))[0]


def case_embeddings_for(ctx: Ctx) -> List[Dict[str, Any]]:
    """The embeddings_for egress statement (the reader's constant _EMBEDDINGS_FOR_CYPHER) for the anchors: record ids and labels exactly, vectors as float32."""
    try:
        stop = ctx.guard()
        if stop:
            return [not_run_entry("embeddings_for (node embeddings by record ids)", "graph_query_api._EMBEDDINGS_FOR_CYPHER", "the export", stop)]
        text = ctx.lf._EMBEDDINGS_FOR_CYPHER
        asked = list(ctx.anchors) + ["NO-SUCH-RECORD"]
        _, rows = ctx.execute(text, {"project_id": PROJECT, "record_ids": asked})
        got = {r["record_id"]: (sorted(r.get("labels") or []), None if r.get("embedding") is None else [_f32(x) for x in r["embedding"]]) for r in rows}
        want: Dict[str, Tuple[List[str], Any]] = {}
        for n in _project_nodes(ctx.graph).values():
            rid = n["properties"].get("record_id")
            if rid in asked:
                emb = n["properties"].get("embedding")
                want[rid] = (sorted(n["labels"]), None if emb is None else [_f32(x) for x in emb])
        differing = [r for r in sorted(set(want) | set(got)) if want.get(r) != got.get(r)]
        return [entry("embeddings_for (node embeddings by record ids)", "graph_query_api._EMBEDDINGS_FOR_CYPHER", "the export: labels exactly, the vector as float32", len(asked),
                      differing, len(got), "a record id that does not exist answers no row on both sides; no vector value is shown")]
    except Exception as exc:  # noqa: BLE001
        return [entry("embeddings_for (node embeddings by record ids)", "graph_query_api._EMBEDDINGS_FOR_CYPHER", "the export", 1, [_exc_text(exc, False)], 0)]


PART_ONE = (case_traversal, case_keyword, case_neighbors, case_paged, case_structural, case_pathway)
PART_TWO = (case_laplacian, case_sheaf, case_allowlist, case_keyword_load, case_pending_cycle, case_embeddings_for)


def run_block(ctx: Ctx, started: Optional[float] = None) -> Dict[str, Any]:
    t0 = started if started is not None else ctx.clock()
    results: List[Dict[str, Any]] = []
    part_one_ms = part_two_ms = 0.0
    for case in PART_ONE:
        if ctx.guard():
            results.append(not_run_entry(case.__name__, "graph_query_api", "the listed text", ctx.guard()))
            continue
        c0 = ctx.clock()
        try:
            results.extend(case(ctx))
        except Exception as exc:  # noqa: BLE001
            results.append(entry(case.__name__, "graph_query_api", "the listed text", 1, [_exc_text(exc, False)], 0))
        part_one_ms += (ctx.clock() - c0) * 1000
    if ctx.graph is None:
        results.append(not_run_entry("every read of part 2 (laplacian, sheaf, path allowlist, keyword index load, flow-weight pending cycle)", "graph_query_api", "the export",
                                     "the key names no export (a rehearsal key such as rehearsal-20261226T043847Z-ixb does): without the graph the key was loaded from there are no expected rows"))
    else:
        for case in PART_TWO:
            if ctx.guard():
                results.append(not_run_entry(case.__name__, "graph_query_api", "the export", ctx.guard()))
                continue
            c0 = ctx.clock()
            try:
                results.extend(case(ctx))
            except Exception as exc:  # noqa: BLE001
                results.append(entry(case.__name__, "graph_query_api", "the export", 1, [_exc_text(exc, False)], 0))
            part_two_ms += (ctx.clock() - c0) * 1000
    results.extend(not_run_entry(n["statement"], n["function"], "-", n["reason"]) for n in NOT_RUN)
    covered = [r for r in results if r["equal"] is not None]
    return {"informative": True, "read_only": True, "falkordb_only": True, "project_id": PROJECT, "budget_s": BLOCK_BUDGET_S,
            "anchors": ctx.anchors, "export_used": ctx.graph is not None, "limits": LIMITS,
            "seconds": round(ctx.clock() - t0, 1), "part_one_ms": round(part_one_ms), "part_two_ms": round(part_two_ms),
            "summary": {"reads": len(covered), "equal": sum(1 for r in covered if r["equal"]),
                        "differing": [r["statement"] for r in covered if not r["equal"] and r.get("result") != "empty"],
                        "empty": [r["statement"] for r in covered if r.get("result") == "empty"],
                        "with_empty_cases": [r["statement"] for r in covered if r.get("empty_cases")],
                        "not_run": [r["statement"] for r in results if r["equal"] is None]},
            "results": results}


# ---------------------------------------------------------------------------------------------------------------------------
# the PUBLIC view (ENC-TSK-T87-2C): the job log is public and the neighbours a differing case names (only_expected, only_got, the matches, the texts of a failing laplacian
# or sheaf case) can belong to other projects: record ids of other projects go to the function log only. The public view keeps statements, results, counts, summary and
# reasons; every list of ids becomes its number of entries and the word withheld; an error text is its type alone (a message can carry a value).
# ---------------------------------------------------------------------------------------------------------------------------
WITHHELD = "withheld"


def _count_only(v: Any) -> Dict[str, Any]:
    return {"entries": len(v), "ids": WITHHELD}


def _public_detail(d: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in d.items():
        if isinstance(v, list):
            out[k] = _count_only(v)
        elif isinstance(v, dict):
            out[k] = _public_detail(v)
        else:
            out[k] = v                                            # numbers, booleans and the anchor id (one of the fixed anchors of the project)
    return out


def public_reader_texts(block: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    """(the block as the public job log gets it, the names of the fields that were withheld)."""
    withheld: List[str] = []
    out = {k: v for k, v in block.items() if k != "results"}
    if isinstance(out.get("error"), str):
        out["error"] = out["error"].split(":", 1)[0][:80]
    results = []
    for r in block.get("results", []):
        pr = dict(r)
        for key in ("differing", "empty_cases"):
            if isinstance(pr.get(key), list):
                pr[key] = _count_only(pr[key])
                withheld.append(f"{r.get('statement')}.{key}")
        if isinstance(pr.get("details"), list):
            pr["details"] = [_public_detail(d) for d in pr["details"]]
            withheld.append(f"{r.get('statement')}.details")
        results.append(pr)
    out["results"] = results
    out["withheld"] = {"fields": sorted(set(w.split(".", 1)[1] for w in withheld)), "note": "lists of record ids are withheld from the public job log; the full evidence is in the function log (evidence sink function)"}
    return out, withheld
