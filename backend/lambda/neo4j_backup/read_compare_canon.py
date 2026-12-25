"""The ONE canonical form of the read comparison (ENC-TSK-T87-0H), used by both sides.

The Neo4j side (the gamma backup function, mode read_compare) and the FalkorDB side (the graph plane ops script, command read-compare) both
turn each statement's rows into the same digests with this file and nothing else, and the ops script compares the two documents with
``compare_statement``. Standard library only, so the backup function can ship it without a layer.

The rules (DOC-6EAED2FA31D8), as built here:
  * engine ids are left out (they differ between the engines); a node is named by its stable key (record_id, doc_id, id, item_id,
    project_id: the first one present, the exporter's order) and its labels, a relationship by type and the two stable keys of its ends;
  * floats are rounded to 1e-6 (NaN and infinity read "NaN", "Infinity", "-Infinity"), so two values inside the list's tolerance read the same (a value exactly on a rounding edge can still split);
  * rows are sorted unless the rule says ranked (then equal scores are put in record order, the same on both sides);
  * the document holds hashes only: per run a count and a digest, and per row its stable key and a hash of the row and of each field, so a
    difference can name the record and the field names it differs in, never a value.
"""
import hashlib
import json
import re

STABLE_KEY_PROPS = ("record_id", "doc_id", "id", "item_id", "project_id")
FLOAT_STEP = 1e-6
PROJECT_ID = "enceladus"
META_NAME = "flow_weight_refresh"
ANCHORS = (
    "ENC-TSK-C64", "ENC-TSK-D68", "ENC-TSK-C96", "ENC-TSK-E19", "ENC-TSK-627", "ENC-TSK-840", "ENC-TSK-B03", "ENC-TSK-C71", "ENC-TSK-B84",
    "ENC-TSK-619", "ENC-TSK-698", "ENC-TSK-211", "ENC-TSK-771", "ENC-TSK-F74", "ENC-TSK-008", "ENC-TSK-G03", "ENC-TSK-599", "ENC-TSK-338",
    "ENC-TSK-986", "ENC-TSK-398",
)  # the 20 anchors of the ranking baseline DOC-CCA6E12455D1, in its order
TITLE_STATEMENT = "R21"  # the one listed statement that returns an anchor's title, so no statement outside the list is needed for tokens
MAX_DIFF_ROWS = 20
RANKED_TIE_FIELD = "score"
INFORMATIVE_COLUMNS = ("fw",)  # rules edges and flow: the flow weight is equal only after a strict reload
PAGE_SIZES = {"ids_limit": 500, "ranked_limit": 20, "adjacency_limit": 5000}
RESULT_ORDERED = ("ranked",)
# The seven statements FalkorDB rejects in their Neo4j text (class DIALECT in the list have no rule of their own): the Neo4j text runs on Neo4j, the
# FalkorDB form (DOC-6605B603BA99) runs on FalkorDB, and the two are compared by these rules.
DIALECT_RULES = {"R12": "ids", "R02": "neighbors", "R03": "path", "R16": "path", "R26": "pathway", "R51": "export_nodes", "R52": "export_rels",
                 "R62": "pathlen", "R63": "pathlen"}
SPECIAL_RULES = ("neighbors", "path", "pathway", "pathlen", "export_nodes", "export_rels")
# What the statement fixes, and only that, is compared (a statement whose engines may legitimately choose differently is not a difference):
#  * R04 and R17 have LIMIT and no ORDER BY, so their rows are a set, not a ranking;
#  * a LIMIT that may cut an unordered or tied result is lifted above the whole result (LIMIT_ALL); a result that reaches it fails as a cap;
#  * R26's edges depend on which shortest path an engine picks: its difference is informative, and the helper R62 (targets reached and the
#    length of a shortest path) is the statement that decides;
#  * R02 returns an arbitrary eight of a neighbour's paths, so only neighbour and start are compared; the distance it computes and does not
#    return (dist) is compared through the helper R63.
#  * R24 scores with flow_weight, which gamma's FalkorDB copy does not follow until ENC-TSK-T85-0K is on and a strict reload is done: a
#    difference is NOT hidden; its evidence names the flow weight as a possible cause (FLOW_WEIGHT_NOTE_IDS).
RULE_OVERRIDES = {"R04": "ids", "R17": "ids"}
LIMIT_ALL = 10000
LIMIT_ALL_IDS = ("R02", "R04", "R12", "R17", "R19", "R20", "R24", "R63")
INFORMATIVE_IDS = ("R26",)
FLOW_WEIGHT_NOTE_IDS = ("R24",)
EXPORT_PAGES = {"neo4j": {"export_nodes": 500, "export_rels": 500}, "falkordb": {"export_nodes": 200, "export_rels": 1000}}


def rule_of(stmt):
    return RULE_OVERRIDES.get(stmt.get("id")) or stmt.get("rule") or DIALECT_RULES[stmt["id"]]


def paging_for(engine, rule):
    """How an export page statement walks the graph on one engine: the cursor parameter, its first value, the page size and the next cursor."""
    if rule not in ("export_nodes", "export_rels"):
        return None
    if engine == "neo4j":
        return {"cursor": "after", "start": "", "page": EXPORT_PAGES["neo4j"][rule], "next": lambda eid: eid}
    return {"cursor": "min_id", "start": 0, "page": EXPORT_PAGES["falkordb"][rule], "next": lambda eid: eid + 1}  # never negative, then last + 1


def _round(x):
    """A float to 1e-6; NaN and the infinities (which no rounding takes) get fixed text forms, the same on both engines."""
    if x != x:
        return "NaN"
    if x in (float("inf"), float("-inf")):
        return "Infinity" if x > 0 else "-Infinity"
    return round(round(x / FLOAT_STEP) * FLOAT_STEP, 6)


def stable_key(props):
    for name in STABLE_KEY_PROPS:
        if isinstance(props, dict) and props.get(name) is not None:
            return str(props[name])
    return None


def _kind(v):
    """'node', 'relationship', 'path' or None for a Neo4j driver object or an op query $graph object."""
    if isinstance(v, dict):
        return v.get("$graph")
    if hasattr(v, "relationships") and hasattr(v, "nodes"):
        return "path"
    if hasattr(v, "start_node") and hasattr(v, "type"):
        return "relationship"
    if hasattr(v, "labels") and hasattr(v, "keys") and hasattr(v, "items"):
        return "node"
    return None


def _node_parts(v):
    if isinstance(v, dict):
        return sorted(v.get("labels") or []), dict(v.get("properties") or {}), v.get("id")
    return sorted(v.labels), dict(v.items()), getattr(v, "element_id", None) or getattr(v, "id", None)


def _node(v):
    labels, props, eid = _node_parts(v)
    return ["N", stable_key(props), labels, canon(props.get("status")), canon(props.get("title"))], eid


def canon(v):
    """The engine-independent form of one value: JSON types only, no engine ids, floats rounded, maps by sorted key."""
    kind = _kind(v)
    if kind == "node":
        return _node(v)[0]
    if kind == "relationship":
        if isinstance(v, dict):
            return ["R", v.get("type")]
        return ["R", v.type]
    if kind == "path":
        pairs = [_node(n) for n in (v["nodes"] if isinstance(v, dict) else v.nodes)]
        rels = v["relationships"] if isinstance(v, dict) else v.relationships
        key_of = {eid: n[1] for n, eid in pairs}
        out_rels = []
        for r in rels:
            if isinstance(r, dict):
                a, b, t = r.get("start"), r.get("end"), r.get("type")
            else:
                a, b, t = getattr(r.start_node, "element_id", None) or r.start_node.id, getattr(r.end_node, "element_id", None) or r.end_node.id, r.type
            out_rels.append(["R", t, key_of.get(a), key_of.get(b)])
        return ["P", [n for n, _ in pairs], out_rels]
    if isinstance(v, bool) or v is None or isinstance(v, (int, str)):
        return v
    if isinstance(v, float):
        return _round(v)
    if isinstance(v, dict):
        return {str(k): canon(v[k]) for k in sorted(v, key=str)}
    if isinstance(v, (list, tuple, set, frozenset)):
        items = [canon(x) for x in v]
        if isinstance(v, (set, frozenset)) or not all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in items):
            return sorted(items, key=_dump)   # a collected list has no order; only a vector (all numbers) keeps its own
        return items
    for attr in ("iso_format", "isoformat"):
        if hasattr(v, attr):
            return getattr(v, attr)()
    return str(v)


def _dump(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), default=str)


def _h(v, n=16):
    return hashlib.sha256(_dump(v).encode()).hexdigest()[:n]


ID_COLUMNS = ("rid", "record_id", "seed", "src", "dst", "s", "t", "id", "nid")  # columns that hold record ids or relationship types, never free text


def _row_key(columns, canon_row, index):
    """The record this row is about: the stable key of a node cell, else the id-like columns joined, else its place. Never free text."""
    for c in canon_row:
        if isinstance(c, list) and c and c[0] == "N" and c[1]:
            return c[1]
    ids = [str(c) for name, c in zip(columns, canon_row) if name in ID_COLUMNS and isinstance(c, str)]
    return "|".join(ids) if ids else "#%d" % index


def _special_row(rule, row):
    """(key, cells) of one row of a DIALECT statement, engine-independent: sets of record ids, path length and ends, stable triples."""
    if rule == "neighbors":
        n, s = canon(row["neighbor"]), canon(row["start"])
        return n[1], [n[1], s[1]]   # the listed paths are an arbitrary eight: not compared; the distance is the helper R63's
    if rule == "path":
        p = canon(row["path"])
        nodes = p[1]
        no_project = not any("Project" in n[2] for n in nodes)
        return "%s|%s" % (nodes[0][1], nodes[-1][1]), [len(p[2]), nodes[0][1], nodes[-1][1], no_project]
    if rule == "pathway":
        return "%s|%s|%s" % (row["s"], row["etype"], row["e"]), [row["etype"], row["s"], row["e"]]
    if rule == "pathlen":
        return str(row["target"]), [row["target"], row["hops"]]
    if rule == "export_nodes":
        key = stable_key(row["props"])
        return key or "#", ["N", key, sorted(row["labels"])]
    key = "%s|%s|%s" % (row["start_key"], row["type"], row["end_key"])
    return key, ["R", row["type"], row["start_key"], row["end_key"]]


def _digest_special(rule, rows):
    cooked = sorted((_special_row(rule, r) for r in rows), key=lambda kc: _dump(kc[1]))
    entries = [[key, _h(cells, 12), {}] for key, cells in cooked]
    return {"n": len(entries), "d": _h([e[1] for e in entries]), "entries": entries}


def digest_run(rule, columns, rows):
    """One run (one parameter set) of one statement -> {"n", "d", "entries": [[key, rowhash, {field: hash}]]}. Hashes only."""
    if rule in SPECIAL_RULES:
        return _digest_special(rule, rows)
    if rule == "flow" and list(columns) == ["total"]:
        # ENC-TSK-T87-0O (R11): FalkorDB's form counts the rows of the pattern in one aggregate, because the pattern returns more rows than the
        # engine's result limit; the run's row count is that total, which the rule "flow" compares with the Neo4j row count.
        total = int(rows[0]["total"]) if rows else 0
        return {"n": total, "d": _h(["flow-total", total]), "entries": []}
    cooked = []
    for i, row in enumerate(rows):
        cells = [canon(row[c]) for c in columns]
        if rule in ("edges", "flow"):
            cells = [c for c, name in zip(cells, columns) if name not in INFORMATIVE_COLUMNS]
            names = [n for n in columns if n not in INFORMATIVE_COLUMNS]
        else:
            names = list(columns)
        if rule == "nodeset":
            nodes = [c for c in cells if isinstance(c, list) and c and c[0] == "N"]
            nodes += [n for c in cells if isinstance(c, list) and c and c[0] == "P" for n in c[1]]
            for n in nodes:
                cooked.append((n[1], n, ["node"], i))
            continue
        cooked.append((_row_key(names, cells, i), cells, names, i))
    if rule == "nodeset":
        seen = {}
        for key, n, names, _ in cooked:
            seen[_dump(n)] = (key, n, names)
        cooked = [(k, n, names, 0) for k, n, names in (seen[x] for x in sorted(seen))]
    elif rule in RESULT_ORDERED:
        cooked = _ranked_order(cooked)
    elif rule in ("meta", "row_exists"):
        cooked = [(key, [], names, i) for key, _, names, i in cooked]
    else:
        cooked.sort(key=lambda t: _dump(t[1]))
    entries = []
    for key, cells, names, _ in cooked:
        fields = {n: _h(c, 6) for n, c in zip(names, cells)} if len(names) > 1 and rule != "nodeset" and len(cooked) <= 20000 else {}
        entries.append([key, _h(cells, 12), fields])
    return {"n": len(entries), "d": _h([e[1] for e in entries]), "entries": entries}


def _ranked_order(cooked):
    """Keep the engine's order, but inside a run of equal rounded scores put the rows in record order (a tie is the same on both sides)."""
    out, group = [], []
    last = object()
    for item in cooked:
        score = _score(item[1])
        if group and score != last:
            out.extend(sorted(group, key=lambda t: (str(t[0]), _dump(t[1]))))
            group = []
        group.append(item)
        last = score
    out.extend(sorted(group, key=lambda t: (str(t[0]), _dump(t[1]))))
    return out


def _score(cells):
    for c in reversed(cells):
        if isinstance(c, float):
            return c
    return None


def bind_runs(stmt, titles=None):
    """The parameter sets one statement runs with, as [(label, params)]. Anchor statements run once per anchor, rids and ids statements with
    all anchors, the adjacency page at offset 0 and 5000. ``titles`` maps anchor -> title for the statements that take search words."""
    names = set(stmt["params"])
    rule = rule_of(stmt) if (stmt.get("rule") or stmt.get("id") in DIALECT_RULES) else None
    base = {}
    if rule in ("export_nodes", "export_rels"):
        return [("export", {})]
    if "from_id" in names and "to_id" in names:
        pairs = list(zip(ANCHORS, ANCHORS[1:]))
        return [("%s>%s" % p, {"from_id": p[0], "to_id": p[1], "project_id": PROJECT_ID}) for p in pairs]
    if "project_id" in names:
        base["project_id"] = PROJECT_ID
    if "pid" in names:
        base["pid"] = PROJECT_ID
    if "name" in names:
        base["name"] = META_NAME
    if "limit" in names and stmt.get("id") in LIMIT_ALL_IDS:
        base["limit"] = LIMIT_ALL
    elif "limit" in names:
        base["limit"] = PAGE_SIZES["ranked_limit"] if rule in ("ranked", "neighbors") else (
            PAGE_SIZES["adjacency_limit"] if "offset" in names else PAGE_SIZES["ids_limit"])
    if "rids" in names:
        base["rids"] = list(ANCHORS)
    if "ids" in names:
        base["ids"] = list(ANCHORS)
    if "offset" in names:
        return [("offset %d" % off, dict(base, offset=off)) for off in (0, PAGE_SIZES["adjacency_limit"])]
    anchored = [n for n in ("record_id", "rid") if n in names]
    words = [n for n in ("search_query", "tokens") if n in names]
    if not anchored and not words:
        return [("", base)]
    runs = []
    for a in ANCHORS:
        p = dict(base)
        for n in anchored:
            p[n] = a
        title = (titles or {}).get(a)
        if "search_query" in names:
            p["search_query"] = title if title else a
        if "tokens" in names:
            p["tokens"] = tokens_of(title if title else a)
        runs.append((a, p))
    return runs


def tokens_of(title):
    return [t for t in re.findall(r"[a-z0-9]+", str(title).lower()) if len(t) > 2][:6]


def statement_text_sha256(text):
    """sha256 of the statement text a digest was made with (ENC-TSK-T87-0L): the Neo4j digest carries it per statement, and read-compare refuses a
    digest whose hash is missing or differs from the checkout's list, so a changed statement text is never compared against an older result."""
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()


def run_statement(stmt, execute, titles=None, row_cap=None, text=None, paging=None):
    """Run one listed statement on one engine through ``execute(text, params) -> (columns, rows)`` and return its digest document.
    ``text`` is the engine's own form of a DIALECT statement; ``paging`` (see paging_for) walks an export page statement to its end.
    A run that reaches ``row_cap`` rows (the engine's result cap) is marked capped: the caller fails the whole run on it."""
    rule = rule_of(stmt)
    text = text or stmt["statement"]
    runs, capped = [], []
    if paging:
        rows, cursor = [], paging["start"]
        while True:
            columns, page = execute(text, {paging["cursor"]: cursor, "page": paging["page"]})
            rows.extend(page)
            if row_cap and len(page) >= row_cap:
                capped.append("export")
            if len(page) < paging["page"]:
                break
            cursor = paging["next"](page[-1]["eid"])
        run = digest_run(rule, columns, rows)
        run["label"] = "export"
        runs.append(run)
    else:
        for label, params in bind_runs(stmt, titles):
            columns, rows = execute(text, params)
            run = digest_run(rule, columns, rows)
            run["label"] = label
            if (row_cap and len(rows) >= row_cap) or (params.get("limit") == LIMIT_ALL and len(rows) >= LIMIT_ALL):
                capped.append(label)
            runs.append(run)
    doc = {"id": stmt["id"], "rule": rule, "runs": runs, "n": sum(r["n"] for r in runs), "d": _h([r["d"] for r in runs]),
           "text_sha256": statement_text_sha256(text)}
    if capped:
        doc["capped"] = capped
    return doc


def summary(doc):
    """The digest document without its per-row entries (what a response or an evidence document carries)."""
    out = {k: v for k, v in doc.items() if k != "runs"}
    out["runs"] = [{k: r[k] for k in ("label", "n", "d")} for r in doc["runs"]]
    return out


def compare_statement(rule, a, b):
    """Compare two digest documents (a: Neo4j, b: FalkorDB). Returns {"result", "n_neo4j", "n_falkordb", "differing": [...]}; the differing rows
    are named by stable key and field names only, at most MAX_DIFF_ROWS, never a value."""
    out = {"result": "equal", "n_neo4j": a["n"], "n_falkordb": b["n"], "differing": []}
    if rule == "meta":
        if a["n"] == b["n"]:
            return out
        out["result"] = "expected_difference" if b["n"] == 0 else "differs"
        out["reason"] = "no standing projection on FalkorDB: zero rows is right (GRAPH_SIGNAL_MODE cypher_fallback)" if b["n"] == 0 else "FalkorDB holds rows"
        return out
    if a["d"] == b["d"]:
        return out
    if rule in ("row_exists", "flow"):
        out["result"] = "equal" if a["n"] == b["n"] else "differs"
        if out["result"] == "equal":
            out["note"] = "counts equal; values are informative (equal only after a strict reload)"
        return out
    out["result"] = "differs"
    if any("entries" not in r for r in a["runs"] + b["runs"]):
        out["detail"] = "digest level only: the per-row hashes were not read"
        return out
    by_label_b = {r["label"]: r for r in b["runs"]}
    missing = extra = 0
    for ra in a["runs"]:
        rb = by_label_b.get(ra["label"])
        if rb is None:
            continue
        ea, eb = {}, {}
        for e in ra["entries"]:
            ea.setdefault(e[0], []).append(e)
        for e in rb["entries"]:
            eb.setdefault(e[0], []).append(e)
        for key in sorted(set(ea) | set(eb), key=str):
            la, lb = ea.get(key, []), eb.get(key, [])
            if sorted(x[1] for x in la) == sorted(x[1] for x in lb):
                continue
            if not la:
                extra += len(lb)
            elif not lb:
                missing += len(la)
            if len(out["differing"]) < MAX_DIFF_ROWS:
                fields = sorted({n for x in la + lb for n in x[2]}) if la and lb else []
                if la and lb and len(la) == len(lb):
                    fields = sorted(n for n in {n for x in la + lb for n in x[2]} if {x[2].get(n) for x in la} != {x[2].get(n) for x in lb})
                out["differing"].append({"run": ra["label"], "key": key, "fields": fields,
                                         "side": "both" if la and lb else ("neo4j_only" if la else "falkordb_only")})
        if ra["n"] != rb["n"] and ra["entries"] == [] and rb["entries"] == []:
            out["count_only"] = True
    out["missing_in_falkordb"], out["extra_in_falkordb"] = missing, extra
    if not out["differing"] and a["n"] == b["n"]:
        out["result"] = "equal_by_content_differs_in_order" if rule in RESULT_ORDERED else "differs"
    return out


def decide(per_statement):
    """The run's verdict from the per-statement comparisons."""
    bad = [s["id"] for s in per_statement if s["result"] not in ("equal", "expected_difference", "informative_difference", "refused_as_expected",
                                                               "rejected_as_expected")]
    return {"passed": not bad, "differing_statements": bad}
