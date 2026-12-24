#!/usr/bin/env python3
"""Record Aura's answers so parity and latency can be re-scored after Aura is gone.

ENC-TSK-T80 (ENC-PLN-110, BRD requirement V5-FR-9). Read-only, three ways: every
session is opened in READ mode; the tool itself refuses any statement with a write
clause or an unlisted procedure; and before capturing it sends a write that matches
no node and stops unless the server refuses it.

  capture   for each anchor: vector top 50, keyword top 20, neighbours and shortest
            paths, with ids, order, scores and timings.
  rescore   compare a candidate capture (same shape, any engine) with a stored
            one. Needs no database.

Anchors file: {"drawn": "<how they were drawn>", "ids": ["ENC-TSK-009", ...]}.

Connection: NEO4J_URI, NEO4J_USERNAME and NEO4J_PASSWORD from the environment, or
--secret-id <name> (same three keys) read at run time and never printed.

Index names, vector filter and keyword query mirror
backend/lambda/graph_query_api/lambda_function.py. Shortest paths follow every edge
type to depth 4; they are not the production pathway walk.

Load on the database: at most 14 read statements an anchor (561 for 40 anchors).
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import sys
import time
from typing import Any, Callable, Dict, List, Optional

VECTOR_INDEXES = (
    "governed_task_embedding",
    "governed_issue_embedding",
    "governed_feature_embedding",
    "governed_plan_embedding",
    "governed_lesson_embedding",
    "governed_document_embedding",
)
KEYWORD_INDEX = "governed_record_text_ft"
VECTOR_TOP = 50
KEYWORD_TOP = 20
PATH_TARGETS = 5
_LUCENE_SPECIAL = set('+-&|!(){}[]^"~*?:\\/')

FIELD_BOOSTS = (("title", 3), ("intent", 2), ("description", 1))
_WRITE_CLAUSE = re.compile(r"\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|FOREACH|LOAD\s+CSV)\b", re.IGNORECASE)
_PROCEDURE = re.compile(r"\bCALL\s+([A-Za-z0-9_.]+|\{)", re.IGNORECASE)
_READ_PROCEDURES = {"db.index.vector.queryNodes", "db.index.fulltext.queryNodes"}
# Matches nothing, so it changes nothing even on a server that wrongly accepts it.
WRITE_PROBE = "MATCH (n:__AuraCaptureProbe__) SET n.record_id = n.record_id"

Run = Callable[[str, Dict[str, Any]], List[Dict[str, Any]]]


def project_of(record_id: str) -> str:
    """Project id from a record id prefix, for the projects the anchors span."""
    return {
        "ENC": "enceladus", "DVP": "devops", "INT": "intelligence", "HFY": "harrisonfamily",
        "MOD": "mod", "FLY": "travel", "GLC": "glamcocks", "FIN": "finance", "JAP": "jobapps",
    }.get(record_id.split("-", 1)[0], "")


def assert_read_only(cypher: str) -> None:
    if _WRITE_CLAUSE.search(cypher):
        raise ValueError("refused: the statement has a write clause")
    unlisted = [p for p in _PROCEDURE.findall(cypher) if p not in _READ_PROCEDURES]
    if unlisted:
        raise ValueError("refused: procedure not on the read list: " + ", ".join(unlisted))


def lucene_query(text: str) -> str:
    """The production keyword query: tokens of two or more characters, boosted per field."""
    tokens = list(dict.fromkeys(t for t in text.lower().split() if len(t) >= 2))
    plain = " OR ".join("".join("\\" + c if c in _LUCENE_SPECIAL else c for c in t) for t in tokens)
    return " OR ".join(f"{field}:({plain})^{boost}" for field, boost in FIELD_BOOSTS) if plain else ""


def _timed(run: Run, cypher: str, params: Dict[str, Any], clock=time.perf_counter):
    start = clock()
    try:
        rows = run(cypher, params)
        return rows, round((clock() - start) * 1000, 2), None
    except Exception as exc:  # a failed signal is part of the record, not a crash
        return [], round((clock() - start) * 1000, 2), type(exc).__name__


def _ranked(rows: List[Dict[str, Any]], top: int) -> List[Dict[str, Any]]:
    best: Dict[str, float] = {}
    for r in rows:
        rid = r.get("rid")
        if rid and r["score"] > best.get(rid, float("-inf")):
            best[rid] = r["score"]
    ordered = sorted(best.items(), key=lambda kv: (-kv[1], kv[0]))[:top]
    return [{"rank": i, "id": rid, "score": score} for i, (rid, score) in enumerate(ordered, 1)]


def capture_anchor(run: Run, record_id: str) -> Dict[str, Any]:
    pid = project_of(record_id)
    base = {"rid": record_id, "pid": pid}
    rows, ms, err = _timed(
        run,
        "MATCH (n {record_id: $rid, project_id: $pid}) "
        "RETURN n.title AS title, n.intent AS intent, n.embedding AS embedding LIMIT 1",
        base,
    )
    if not rows:
        return {"anchor": record_id, "project_id": pid, "found": False, "error": err, "ms": ms}
    title, embedding = rows[0].get("title") or "", rows[0].get("embedding")
    intent = rows[0].get("intent")
    title = " ".join(f"{title} {intent if isinstance(intent, str) else ''}".split())[:300].strip()
    out: Dict[str, Any] = {"anchor": record_id, "project_id": pid, "found": True, "query_text": title}

    vec_rows: List[Dict[str, Any]] = []
    vec_ms, vec_errors = 0.0, {}
    if embedding:
        for index in VECTOR_INDEXES:
            r, m, e = _timed(
                run,
                "CALL db.index.vector.queryNodes($index, $k, $embedding) YIELD node, score "
                "WHERE node.project_id = $pid AND node.superseded_by IS NULL "
                "RETURN node.record_id AS rid, score",
                {"index": index, "k": VECTOR_TOP, "embedding": list(embedding), "pid": pid},
            )
            vec_rows += r
            vec_ms += m
            if e:
                vec_errors[index] = e
    out["vector"] = {"results": _ranked(vec_rows, VECTOR_TOP), "ms": round(vec_ms, 2),
                     "errors": vec_errors, "had_embedding": bool(embedding)}

    r, m, e = _timed(
        run,
        "CALL db.index.fulltext.queryNodes($index, $q) YIELD node, score "
        "WHERE node.project_id = $pid "
        "RETURN node.record_id AS rid, score ORDER BY score DESC LIMIT $limit",
        {"index": KEYWORD_INDEX, "q": lucene_query(title), "pid": pid, "limit": KEYWORD_TOP},
    )
    out["keyword"] = {"results": _ranked(r, KEYWORD_TOP), "ms": m, "error": e}

    r, m, e = _timed(
        run,
        "MATCH (a {record_id: $rid, project_id: $pid})-[e]-(b) WHERE b.record_id IS NOT NULL "
        "RETURN b.record_id AS id, type(e) AS type, startNode(e) = a AS outgoing "
        "ORDER BY id, type, outgoing",
        base,
    )
    out["neighbours"] = {"results": r, "ms": m, "error": e}

    targets = [x["id"] for x in out["vector"]["results"] if x["id"] != record_id][:PATH_TARGETS]
    paths, path_ms, path_errors = [], 0.0, {}
    for target in targets:
        r, m, e = _timed(
            run,
            "MATCH (a {record_id: $rid, project_id: $pid}), (b {record_id: $target, project_id: $pid}) "
            "MATCH p = shortestPath((a)-[*1..4]-(b)) "
            "RETURN [n IN nodes(p) | n.record_id] AS nodes, [x IN relationships(p) | type(x)] AS types",
            {**base, "target": target},
        )
        path_ms += m
        if e:
            path_errors[target] = e
        paths.append({"target": target, "nodes": r[0]["nodes"] if r else None,
                      "types": r[0]["types"] if r else None})
    out["shortest_paths"] = {"results": paths, "ms": round(path_ms, 2), "errors": path_errors}
    return out


def path_status(anchor: Dict[str, Any]) -> str:
    """complete: at least one path found. failed: a path query raised. empty: neither."""
    paths = anchor.get("shortest_paths") or {}
    if paths.get("errors"):
        return "failed"
    if any(p.get("nodes") for p in paths.get("results", [])):
        return "complete"
    return "empty"


def capture(run: Run, anchors: Dict[str, Any], export_id: str, engine: str) -> Dict[str, Any]:
    results = [capture_anchor(run, rid) for rid in anchors["ids"]]
    shares = {k: 0 for k in ("complete", "failed", "empty")}
    for a in results:
        if a["found"]:
            shares[path_status(a)] += 1
    return {
        "captured_at": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "engine": engine,
        "export_id": export_id,
        "drawn": anchors.get("drawn", ""),
        "anchors": results,
        "found": sum(1 for a in results if a["found"]),
        "anchor_path_shares": shares,
    }


def rescore(reference: Dict[str, Any], candidate: Dict[str, Any]) -> Dict[str, Any]:
    """Mean overlap of the candidate's ids with the reference's, per signal."""
    other = {a["anchor"]: a for a in candidate["anchors"]}
    out: Dict[str, Any] = {}
    for signal in ("vector", "keyword", "neighbours"):
        scores = []
        for a in reference["anchors"]:
            want = {x["id"] for x in (a.get(signal) or {}).get("results", [])}
            if not want:
                continue
            got = {x["id"] for x in (other.get(a["anchor"], {}).get(signal) or {}).get("results", [])}
            scores.append(len(want & got) / len(want))
        out[signal] = {"anchors": len(scores), "mean_overlap": round(sum(scores) / len(scores), 4) if scores else None}
    return out


def _credentials(secret_id: Optional[str]) -> Dict[str, str]:
    if secret_id:
        import boto3

        raw = boto3.client("secretsmanager", region_name=os.environ.get("AWS_REGION", "us-west-2"))
        return json.loads(raw.get_secret_value(SecretId=secret_id)["SecretString"])
    return {k: os.environ[k] for k in ("NEO4J_URI", "NEO4J_PASSWORD")} | {
        "NEO4J_USERNAME": os.environ.get("NEO4J_USERNAME", "neo4j")}


def _open_repository(creds: Dict[str, str]):
    """ENC-TSK-T83-0A: drivers are opened only by the graph adapter."""
    seam = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "backend", "lambda", "graph_sync")
    if seam not in sys.path:
        sys.path.insert(0, seam)
    import graph_repo

    return graph_repo.open_repository(creds, engine="neo4j")


def _read_session(driver, cypher: str, params: Dict[str, Any]) -> List[Dict[str, Any]]:
    with driver.session(default_access_mode="READ") as session:  # neo4j.READ_ACCESS
        return [dict(r) for r in session.run(cypher, **params)]


def _driver_run(driver) -> Run:
    def run(cypher: str, params: Dict[str, Any]) -> List[Dict[str, Any]]:
        assert_read_only(cypher)
        return _read_session(driver, cypher, params)

    return run


def require_server_refuses_writes(driver) -> str:
    """Send the write probe in a READ session; go on only if the server refuses it for that."""
    try:
        _read_session(driver, WRITE_PROBE, {})
    except Exception as exc:
        code = str(getattr(exc, "code", ""))
        if "AccessMode" in code:
            return code
        raise
    raise SystemExit("stopped: the server accepted a write statement in a READ session; nothing was captured")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="command", required=True)
    cap = sub.add_parser("capture")
    cap.add_argument("--anchors", required=True)
    cap.add_argument("--export-id", required=True, help="export the graph's data corresponds to")
    cap.add_argument("--engine", required=True, help="e.g. aura-prod or aura-gamma")
    cap.add_argument("--secret-id")
    cap.add_argument("--out", required=True)
    res = sub.add_parser("rescore")
    res.add_argument("--reference", required=True)
    res.add_argument("--candidate", required=True)
    args = parser.parse_args(argv)

    if args.command == "rescore":
        with open(args.reference) as a, open(args.candidate) as b:
            print(json.dumps(rescore(json.load(a), json.load(b)), indent=2))
        return 0

    with open(args.anchors) as fh:
        anchors = json.load(fh)
    creds = _credentials(args.secret_id)
    driver = _open_repository(creds).driver
    try:
        driver.verify_connectivity()
        refusal = require_server_refuses_writes(driver)
        result = capture(_driver_run(driver), anchors, args.export_id, args.engine)
        result["write_refused_with"] = refusal
    finally:
        driver.close()
    with open(args.out, "w") as fh:
        json.dump(result, fh, indent=1, default=str)
    print(json.dumps({"out": args.out, "found": result["found"], "anchors": len(result["anchors"]),
                      "anchor_path_shares": result["anchor_path_shares"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
