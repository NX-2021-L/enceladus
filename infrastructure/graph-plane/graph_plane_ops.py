#!/usr/bin/env python3
"""Graph plane operations that need the engine host (ENC-TSK-T83-0D, ENC-TSK-T85-0A, ENC-PLN-111).

Run by a dispatch part of .github/workflows/graph-plane-deploy.yml under the deploy role. The engine host is in a private
network, so every statement goes through the plane's in-network graph function (enceladus-graph-<plane>-fn, op=query);
nothing here opens a connection to the engine, reads Secrets Manager or touches production.

  ensure-vector-indexes  create the six cosine vector indexes (labels, property and dimension derived from the seam's
                  code), idempotent, reporting created / already_existed / error per label
  probe           the engine answers from outside its host: op health, then RETURN 1 on a scratch graph
  statement-run   run the two ENC-TSK-T83-0D statements (shortestPath bound in a WITH clause, distinct edge triples) and
                  an id(rel) probe on a small scratch graph, compare with the expected rows, delete the scratch graph
  empty-graph     the way back from a wrong load: count a graph key's nodes and relationships (the default) or, with --apply,
                  delete them in bounded batches and read again; refuses unless the key is typed twice and gamma's graph engine
                  stage allows that key (ENC-TSK-T86-0E, see empty_graph_guards); red unless it ends at 0 nodes and 0 relationships
  read-compare    (ENC-TSK-T87-0H) run the listed read statements on both engines, read only, and compare by digest: the FalkorDB side through
                  this function, the Neo4j side read from S3 (the scheduled gamma backup function wrote it in its read_compare mode; digests, no row
                  contents anywhere; refuses a digest older than 30 hours)
  delete-junk-nodes  (ENC-TSK-V41-0J) list (the default) or, with --apply, delete the one-character placeholder Task, Issue and
                  Feature nodes (ENC-ISS-A55). A delete needs the graph key typed twice, the digest a dry run printed and the
                  approved count per label; anything else refuses without deleting
  export-load     load the nightly bridge export (s3 neo4j-backups/<plane>/latest.json -> run prefix) into a named graph
                  and print the V1 evidence: per-label and per-type counts against the manifest, and every relationship
                  not loaded with its reason

Embeddings (ENC-TSK-T85-0A). Aura stores an embedding as a plain list of floats. FalkorDB, per its documentation (NOT yet
run against 6.0.3 on gamma; the first dry run and a one-node trial are the proof), keeps a vector as its own property
type, written with vecf32([...]) and queried through a vector index created per label and property with a dimension and a
similarity function; a plain list property is an ordinary array that no vector index will see. So export-load takes
--vectors: vecf32 (convert each list of 32 or more numbers on load), plain (keep lists; no vector search) or skip. A dry run
lists every such field with its node count and dimensions; a real load refuses to start until a mode is chosen. Creating
the vector indexes is not done here; it belongs to the adapter's ensure step so index parameters live in one place.

Evidence is ONE JSON document. It is printed to stdout and, with --evidence-log-group, written as CloudWatch Logs events
(stream <command>/<run_id>) so a session can read it; a workflow run summary is not readable by sessions.
Exit 0 = every check passed, 1 = a check failed (evidence still written), 2 = could not run.
"""

from __future__ import annotations

import argparse
import collections
import datetime
import gc
import gzip
import hashlib
import io
import json
import os
import re
import sys
import time
import uuid
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

# The commands whose evidence the graph function's op=evidence accepts (graph-function.yaml _COMMANDS) and the workflow offers; a test
# compares the three lists, so they cannot drift apart: a command missing from the function's list would end RED AFTER it had written.
EVIDENCE_COMMANDS = ("probe", "statement-run", "export-load", "ensure-vector-indexes", "empty-graph", "ensure-indexes", "compare-graphs", "repair-from-export", "read-compare", "delete-junk-nodes")
PLANE_RE = re.compile(r"^[a-z][a-z0-9-]{1,11}$")
GRAPH_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
BATCH = 500
BATCH_BYTES = 3_000_000  # a request is one synchronous invoke (6 MB limit); keep a batch well under it
EID = "__eid"  # temporary node key used to join relationships to nodes; removed at the end


MEMORY_KEYS = ("used_memory", "used_memory_rss", "used_memory_peak", "maxmemory", "total_system_memory")
MEMORY_RSS_FACTOR = 2.0       # a background save can double the resident memory for a moment (copy on write)
MEMORY_LIMIT_SHARE = 0.70     # twice used_memory_rss must stay under this share of total_system_memory


def memory_headroom(numbers: Dict[str, int]) -> Dict[str, Any]:
    """The rule: MEMORY_RSS_FACTOR x used_memory_rss stays under MEMORY_LIMIT_SHARE of total_system_memory. used_memory, used_memory_rss
    and total_system_memory must each be measured (above 0): a number the engine did not give reads 0 and would make 2 x 0 pass every
    limit, so it is red with the reason 'not measured: <name>'. maxmemory 0 is allowed (the engine's word for no limit) and is said so."""
    nums = {k: int(numbers.get(k) or 0) for k in MEMORY_KEYS}
    missing = [k for k in ("used_memory", "used_memory_rss", "total_system_memory") if nums[k] <= 0]
    rss, total = nums["used_memory_rss"], nums["total_system_memory"]
    need = MEMORY_RSS_FACTOR * rss
    ok = not missing and need < MEMORY_LIMIT_SHARE * total
    out: Dict[str, Any] = {"ok": ok, "rule": f"{MEMORY_RSS_FACTOR:g} x used_memory_rss < {int(MEMORY_LIMIT_SHARE * 100)} percent of total_system_memory",
                           "doubled_rss": int(need), "limit": int(MEMORY_LIMIT_SHARE * total) if total > 0 else None,
                           "share_of_total_after_doubling": round(need / total, 4) if total > 0 else None,
                           "maxmemory_note": "maxmemory 0 means the engine has no memory limit of its own" if nums["maxmemory"] == 0 else "maxmemory is set"}
    if missing:
        out["error"] = "not measured: " + ", ".join(missing)
    return out


FUNCTION_ERROR_TEXT_MAX = 2000      # the message of a function error is kept up to this many characters (no stack trace in the text)


class GraphFunctionPayloadError(RuntimeError):
    """A graph function error with the Lambda error payload's own fields: ``error_type`` (errorType, for example ResponseError: the engine's own error
    class) and ``error_message`` (errorMessage as it is, not cut at 300 bytes, not escaped). The text is "graph function error: <errorType>: <errorMessage>"."""

    def __init__(self, error_type: str, error_message: str) -> None:
        self.error_type, self.error_message = error_type, error_message
        super().__init__(f"graph function error: {error_type}: {error_message[:FUNCTION_ERROR_TEXT_MAX]}")


def function_error_from_payload(raw: bytes) -> RuntimeError:
    """The exception for a Lambda FunctionError payload: the structured one when the payload is JSON with an errorMessage, else the decoded text."""
    try:
        body = json.loads(raw)
    except (ValueError, TypeError):
        body = None
    if isinstance(body, dict) and isinstance(body.get("errorMessage"), str):
        return GraphFunctionPayloadError(str(body.get("errorType") or ""), body["errorMessage"])
    text = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    return RuntimeError(f"graph function error: {text[:FUNCTION_ERROR_TEXT_MAX]}")


def error_head(exc: BaseException) -> str:
    """The text of an error that a decision may read: the engine's message BEFORE ', errCtx:' (the context repeats the statement and its parameters, so a
    word in it - connect, timeout, an id - says nothing about the error)."""
    text = getattr(exc, "error_message", None)
    text = text if isinstance(text, str) else str(exc)
    return text.split(", errCtx:", 1)[0]


class GraphFunction:
    """The plane's graph function. ``invoke`` is injectable for tests."""

    def __init__(self, plane: str, graph: str, invoke: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None):
        self.name = f"enceladus-graph-{plane}-fn"
        self.graph = graph
        self._invoke = invoke or self._boto_invoke
        self.calls = 0

    def _boto_invoke(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        import boto3
        from botocore.config import Config

        client = boto3.client("lambda", config=Config(retries={"total_max_attempts": 1}, read_timeout=60, connect_timeout=5))
        resp = client.invoke(FunctionName=self.name, InvocationType="RequestResponse",
                             Payload=json.dumps(payload, default=str).encode())
        raw = resp["Payload"].read()
        if resp.get("FunctionError"):
            raise function_error_from_payload(raw)
        return json.loads(raw or b"{}")

    def query(self, cypher: str, params: Optional[Dict[str, Any]] = None, graph: Optional[str] = None
              ) -> List[Dict[str, Any]]:
        self.calls += 1
        body = self._invoke({"op": "query", "graph": graph or self.graph, "cypher": cypher, "params": params or {}})
        header = [h[1] if isinstance(h, (list, tuple)) and len(h) > 1 else h for h in body.get("header") or []]
        return [dict(zip(header, row)) for row in body.get("rows") or []]

    def health(self) -> None:
        self._invoke({"op": "health"})

    def memory(self) -> Dict[str, int]:
        """The engine's own INFO memory numbers through op=memory of the graph function (numbers only)."""
        body = self._invoke({"op": "memory"})
        return {k: int(body.get(k) or 0) for k in MEMORY_KEYS}


EVIDENCE_CHUNK = 150_000  # characters; the document is ASCII-only JSON, so this is also bytes (limit 200 KB)


def send_evidence_via_function(fn: "GraphFunction", command: str, run_id: str, text: str) -> int:
    """Send the evidence document through op=evidence of the graph function, which prints each chunk as one log line
    (fixed prefix GRAPH_EVIDENCE) into its own log group. Returns the number of chunks. Raises when a chunk is refused."""
    chunks = [text[i:i + EVIDENCE_CHUNK] for i in range(0, len(text), EVIDENCE_CHUNK)] or [""]
    for seq, chunk in enumerate(chunks):
        reply = fn._invoke({"op": "evidence", "doc": chunk, "seq": seq, "total": len(chunks),
                            "run_id": run_id, "command": command})
        if not (isinstance(reply, dict) and reply.get("ok")):
            raise RuntimeError(f"evidence chunk {seq + 1}/{len(chunks)} was not accepted: {str(reply)[:200]}")
    return len(chunks)


def emit(command: str, run_id: str, evidence: Dict[str, Any], log_group: Optional[str],
         logs_client: Any = None, out: Any = None, stream: Optional[str] = None,
         sink: str = "stdout", fn: Optional["GraphFunction"] = None) -> None:
    text = json.dumps(evidence, indent=2, sort_keys=True, default=str)
    (out or sys.stdout).write(text + "\n")
    if sink == "function":
        if fn is None:
            raise ValueError("--evidence-sink function needs the graph function")
        send_evidence_via_function(fn, command, run_id, text)
        return
    if sink == "stdout" and not log_group:
        return
    if not log_group:
        raise ValueError("--evidence-sink log-group needs --evidence-log-group")
    client = logs_client
    if client is None:
        import boto3

        client = boto3.client("logs")
    stream = stream or f"{command}/{run_id}"
    try:
        client.create_log_group(logGroupName=log_group)
    except Exception as exc:  # noqa: BLE001 - already exists is the normal case
        if "ResourceAlreadyExistsException" not in repr(exc):
            raise
    client.create_log_stream(logGroupName=log_group, logStreamName=stream)
    # one event per 200 KB chunk keeps each under the 256 KB event limit
    chunks = [text[i:i + 200_000] for i in range(0, len(text), 200_000)] or [""]
    now = int(time.time() * 1000)
    client.put_log_events(logGroupName=log_group, logStreamName=stream,
                          logEvents=[{"timestamp": now + i, "message": c} for i, c in enumerate(chunks)])


# ------------------------------------------------------------------------------------------------
# statement-run
# ------------------------------------------------------------------------------------------------
FIXTURE = (
    "CREATE (p:Project {record_id: 'P', project_id: 'x'}), "
    "(a:Task {record_id: 'A', project_id: 'x'}), (b:Task {record_id: 'B', project_id: 'x'}), "
    "(c:Task {record_id: 'C', project_id: 'x'}), (d:Task {record_id: 'D', project_id: 'x'}), "
    "(e:Task {record_id: 'E', project_id: 'x'}), "
    "(a)-[:RELATES_TO]->(b), (b)-[:PARENT_OF]->(c), (a)-[:RELATES_TO]->(d), (d)-[:RELATES_TO]->(e), "
    "(e)-[:PARENT_OF]->(c), (a)-[:BELONGS_TO]->(p), (c)-[:BELONGS_TO]->(p)"
)
ALLOWED = "RELATES_TO|PARENT_OF"
# ENC-TSK-T85-0H. The fixture has ONE shortest path from A to C (A-B-C, 2 hops; A-D-E-C is 3 hops) and one to D (A-D), so
# the engine has no tie to break and the walk's edge set is exactly this, in either engine.
WALK_EXPECTED = {("RELATES_TO", "A", "B"), ("PARENT_OF", "B", "C"), ("RELATES_TO", "A", "D")}

# graph_query_api/lambda_function.py, the non-Neo4j branch of the path search (about line 996)
PATH_STATEMENT = (
    "MATCH (a), (b) "
    "WHERE a.record_id = $from_id AND a.project_id = $project_id "
    "AND b.record_id = $to_id AND b.project_id = $project_id "
    f"WITH a, b, shortestPath((a)-[:{ALLOWED}*..5]-(b)) AS path "
    "WHERE path IS NOT NULL "
    "RETURN length(path) AS hops, [n IN nodes(path) | n.record_id] AS ids"
)
# the same form at the bound the API allows as its largest depth (ENC-TSK-T85-0K): the shortest path is still 2 hops
PATH_STATEMENT_DEPTH_9 = PATH_STATEMENT.replace("*..5", "*..9")
# the non-Neo4j branch of the pathway walk (about line 2800)
WALK_STATEMENT = (
    "MATCH (anchor {record_id: $rid, project_id: $pid}) "
    "MATCH (target) WHERE target.record_id IN $rids AND target.project_id = $pid "
    "AND target.record_id <> $rid "
    "WITH anchor, target, "
    f"shortestPath((anchor)-[:{ALLOWED}*1..3]-(target)) AS path "
    "UNWIND relationships(path) AS rel "
    "WITH DISTINCT type(rel) AS etype, "
    "     startNode(rel).record_id AS s, endNode(rel).record_id AS e "
    "RETURN etype, s, e"
)
ID_PROBE = "MATCH (a {record_id: 'A'})-[r:RELATES_TO]->(b {record_id: 'B'}) RETURN id(r) AS rid"


def _check(name: str, cypher: str, run: Callable[[], List[Dict[str, Any]]],
           expect: Callable[[List[Dict[str, Any]]], bool], required: bool = True) -> Dict[str, Any]:
    t0 = time.perf_counter()
    try:
        rows = run()
        ok = bool(expect(rows))
        return {"name": name, "cypher": cypher, "ok": ok, "required": required, "rows": rows,
                "ms": round((time.perf_counter() - t0) * 1000.0, 1)}
    except Exception as exc:  # noqa: BLE001
        return {"name": name, "cypher": cypher, "ok": False, "required": required, "error": str(exc)[:400],
                "ms": round((time.perf_counter() - t0) * 1000.0, 1)}



# ------------------------------------------------------------------------------------------------
# statement shapes: every distinct statement the six graph functions send today (the golden capture of the pre-seam tree),
# run once each with fixture parameters, so the list of what FalkorDB rejects exists BEFORE dual-write is switched on.
# ------------------------------------------------------------------------------------------------
GOLDEN_REL = "../../backend/lambda/graph_sync/golden_neo4j_statements_pre_seam_8b76abc4.json"
NEO4J_ONLY = ("gds.", "db.index.fulltext", "SHOW ", "dbms.", "CREATE CONSTRAINT", "DROP CONSTRAINT", "CREATE INDEX",
              "CREATE VECTOR INDEX", "DROP INDEX", "db.labels", "db.relationshipTypes", "db.propertyKeys",
              "db.schema", "db.index.vector.queryNodes", "apoc.")
LIST_NAMES = ("rows", "rids", "ids", "keys", "refs", "records", "targets", "labels", "types", "members", "batch",
              "touched", "owned")
MAP_NAMES = ("props", "properties")
# The property kinds graph_sync really writes: string, integer, float, boolean, list of strings, and a missing value (None).
PROPS_REAL = {"title": "t", "status": "open", "priority": 2, "score": 0.5, "is_placeholder": False,
              "tags": ["a", "b"], "description": None}
# One property FalkorDB does NOT accept (a nested map). It must be reported as rejected: it tells whether a real record
# that carries one can break an upsert on the second engine.
PROPS_NESTED = dict(PROPS_REAL, meta={"a": 1})
WRITE_RE = re.compile(r"\b(CREATE|MERGE|SET|DELETE|REMOVE)\b", re.I)
# Callers whose Lambda has a dual-write sink (GRAPH_DUAL_WRITE_GRAPH is set on GraphSync and GraphHealthMetrics only,
# 02-compute.yaml); every other caller's writes are NOT replayed (the sink is None, graph_repo logs a warning).
SINK_CALLERS = ("gs", "backfill", "ghm")


def no_sink_functions() -> Dict[str, Any]:
    """ENC-TSK-T85-0T: the Lambda functions that carry the engine stage and have NO dual-write sink, from the contract gate's pinned set
    (tools/verify_graph_engine_contract.py; its template check keeps the set equal to 02-compute.yaml). One line in the evidence."""
    import importlib.util
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools", "verify_graph_engine_contract.py")
    spec = importlib.util.spec_from_file_location("verify_graph_engine_contract_t85_0t", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return {"writes_not_replayed_known_gap": sorted(mod.NO_SINK_KNOWN_GAP), "known_gap_owner": mod.NO_SINK_KNOWN_GAP_OWNER,
            "known_gap_sites": list(mod.NO_SINK_KNOWN_GAP_SITES), "no_writes": sorted(mod.NO_SINK_NO_WRITES),
            "line": mod.no_sink_line(mod.GRAPH_CALLERS, mod.DUAL_WRITE_CALLERS)}


def _fixture_value(name: str) -> Any:
    n = name.lower().lstrip("_")
    if n in ("k", "top_k", "limit", "max_depth", "depth", "n", "offset", "page", "skip", "maxiter"):
        return 3
    if n in ("threshold", "weight", "score", "alpha", "decay", "default", "delta", "mu", "damping"):
        return 0.5
    if n == "tokens":
        return ["x"]
    if n in MAP_NAMES:  # SET n += $props needs a map of primitives, not a string (ENC-TSK-T85-0H)
        return dict(PROPS_REAL)
    if n in OBJECT_KEYS:
        return OBJECT
    if n in ("embedding", "query_embedding", "vec"):
        return [0.1] * 8
    if n.endswith("_ts") or n.startswith("t_") or n in ("now", "since", "cutoff", "ts"):
        return 1
    if any(n == w or n.endswith("_" + w) or n.endswith(w) for w in LIST_NAMES):
        return []
    return "x"


def load_shapes(golden_path: str) -> List[Dict[str, Any]]:
    with open(golden_path, encoding="utf-8") as fh:
        calls = json.load(fh)
    seen: Dict[str, Dict[str, Any]] = {}
    for call in calls:
        for st in call.get("statements") or []:
            if "text" not in st:  # a session-open record, not a statement
                continue
            text = st["text"]
            e = seen.setdefault(text, {"text": text, "params": list(st.get("params") or []), "callers": []})
            if call.get("call") not in e["callers"]:
                e["callers"].append(call.get("call"))
    return list(seen.values())


def _is_write(text: str) -> bool:
    return bool(WRITE_RE.search(text))


def _is_delete(text: str) -> bool:
    return bool(re.search(r"\bDELETE\b", text, re.I))


def _has_sink(callers: List[str]) -> bool:
    return any(str(c).split(".")[0] in SINK_CALLERS for c in callers)


ROW_KEY_RE = re.compile(r"__row\.(\w+)")
PROPS_BATCHED = dict(PROPS_REAL, title="batched")
PROPS_BACKFILL = dict(PROPS_REAL, title="backfill")

# The ids every write is sent with, ONE plan for the parameters and for the read-backs (ENC-TSK-T85-0M). A statement that
# takes a subject and an object gets two DIFFERENT seeded nodes (x to y per record; y to z batched; w for the backfill
# writer), so each statement does something and each writer leaves its own trace. With one id for both ends the first
# run created x-to-x edges and the read-backs looked for x-to-y.
SUBJECT, OBJECT = "x", "y"                 # the per-record shapes (graph_sync)
BATCH_SUBJECT, BATCH_OBJECT = "y", "z"     # the batched flush shapes
BACKFILL_ID = "w"                          # the backfill node upsert, so it cannot overwrite what graph_sync wrote
SUBJECT_KEYS = ("record_id", "rid", "aid", "tid", "child_id", "source_id")
OBJECT_KEYS = ("bid", "iid", "fid", "parent_id", "target_id", "to_id")
SEED_IDS = (SUBJECT, OBJECT, BATCH_OBJECT, BACKFILL_ID)


def _row_value(key: str) -> Any:
    """A batched row carries the keys the statement reads from __row. Node ids are 'y' here (the per-record shapes use
    'x'), so a read-back can tell which of the two wrote a value."""
    if key == "__i":
        return 0
    if key in SUBJECT_KEYS:
        return BATCH_SUBJECT
    if key in OBJECT_KEYS:
        return BATCH_OBJECT
    if key in MAP_NAMES:
        return dict(PROPS_BATCHED)
    return _fixture_value(key)


def _batched_rows(text: str, props: Optional[Dict[str, Any]] = None) -> Optional[List[Dict[str, Any]]]:
    keys = sorted(set(ROW_KEY_RE.findall(text)) | ({"__i"} if "__row.__i" in text else set()))
    if "UNWIND $__rows" not in text:
        return None
    row = {k: _row_value(k) for k in keys}
    if props is not None and "props" in row:
        row["props"] = props
    return [row]


def _params_for(sh: Dict[str, Any], props: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    rows = _batched_rows(sh["text"], props)
    if rows is not None:
        return {"__rows": rows}
    params = {name: _fixture_value(name) for name in sh["params"]}
    if str(sh["callers"][0]).startswith("backfill") and "record_id" in params and "props" in params:
        params["record_id"] = BACKFILL_ID
        params["props"] = dict(PROPS_BACKFILL)
    if props is not None and "props" in params:
        params["props"] = props
    return params


LABEL_RE = re.compile(r"\(\s*\w*\s*:\s*`?([A-Za-z_]\w*)`?")


def seed_statements(shapes: List[Dict[str, Any]]) -> List[str]:
    """For every label a write shape names, two nodes (record_id x and y, project x), so the shapes' MATCH ... SET and MATCH
    ... MERGE bodies really run: with nothing to match they only parse (ENC-TSK-T85-0H)."""
    labels = set()
    for sh in shapes:
        if _is_write(sh["text"]) and not any(tok in sh["text"] for tok in NEO4J_ONLY):
            labels.update(LABEL_RE.findall(sh["text"]))
    labels -= {"Project", "GdsProjectionMeta"}
    out = []
    for lab in sorted(labels):
        if not IDENT_RE.match(lab):
            continue
        out.append(f"UNWIND {list(SEED_IDS)!r} AS i MERGE (n:{lab} {{record_id: i}}) "
                   "SET n.project_id = 'x', n.is_placeholder = false")
    return out


def run_shapes(fn: GraphFunction, shapes: List[Dict[str, Any]],
               rewrite: Optional[Callable[[str], str]] = None,
               between: Optional[Callable[[], None]] = None,
               after_delete: Optional[Callable[[], None]] = None) -> Dict[str, Any]:
    """Each shape once. A WRITE shape is sent in the form the dual-write replay sends (``rewrite`` is
    graph_repo.to_secondary_dialect; it changes only the embedding SET, so every other write is identical to the pre-seam
    text). A write rejected from a caller that has a sink (gs, backfill, ghm) is ``gating_rejected`` and fails the run; writes
    from callers without a sink, and every read, stay evidence. Batched shapes (UNWIND $__rows ... CALL {...}) get one real
    row with the keys the statement reads. DELETE shapes run last, after ``between`` (the read-backs), so the nodes the
    writes created are still there to read."""
    ok: List[Dict[str, Any]] = []
    rejected: List[Dict[str, Any]] = []
    neo4j_only: List[Dict[str, Any]] = []
    dw: Dict[str, Any] = {"write_shapes": 0, "changed_by_rewrite": 0, "accepted": 0, "batched_executed": 0,
                          "gating_rejected": [], "not_replayed_by_configuration_rejected": []}
    probe: List[Dict[str, Any]] = []
    rw = rewrite or (lambda q: q)

    def one(sh: Dict[str, Any]) -> None:
        text = sh["text"]
        write = _is_write(text)
        sent = rw(text) if write else text
        params = _params_for(sh)
        if write:
            dw["write_shapes"] += 1
            dw["changed_by_rewrite"] += int(sent != text)
            dw["batched_executed"] += int("__rows" in params)
        try:
            fn.query(sent, params)
            ok.append({"text": sent[:120], "callers": sh["callers"]})
            dw["accepted"] += int(write)
        except Exception as exc:  # noqa: BLE001 - a rejection is the finding, not a crash
            rec = {"text": sent[:600], "callers": sh["callers"], "error": str(exc)[:300], "write": write}
            rejected.append(rec)
            if write:
                (dw["gating_rejected"] if _has_sink(sh["callers"])
                 else dw["not_replayed_by_configuration_rejected"]).append(rec)

    live: List[Dict[str, Any]] = []
    for sh in shapes:
        if any(tok in sh["text"] for tok in NEO4J_ONLY):
            neo4j_only.append({"text": sh["text"][:300], "callers": sh["callers"]})
        else:
            live.append(sh)
    first = [sh for sh in live if not _is_delete(sh["text"])]
    wipe = [sh for sh in live if _is_delete(sh["text"]) and sh["text"].startswith("MATCH (n) DETACH")]
    last = [sh for sh in live if _is_delete(sh["text"]) and sh not in wipe]
    for sh in first:
        one(sh)
    if between is not None:
        between()
    # a nested map inside props: what FalkorDB refuses; rejected is the expected answer, accepted means a real record
    # that carries one would be written
    for sh in first:
        if _is_write(sh["text"]) and ("props" in sh["params"] or "__row.props" in sh["text"]):
            try:
                fn.query(rw(sh["text"]), _params_for(sh, dict(PROPS_NESTED)))
                probe.append({"callers": sh["callers"], "rejected": False})
            except Exception as exc:  # noqa: BLE001
                probe.append({"callers": sh["callers"], "rejected": True, "error": str(exc)[:200]})
    for sh in last:
        one(sh)
    if after_delete is not None:  # before the wipe-everything shape, so "gone" is the effect of the delete shapes
        after_delete()
    for sh in wipe:
        one(sh)
    return {"distinct_statements": len(shapes), "accepted": len(ok), "rejected": len(rejected),
            "neo4j_only_refused_by_design": len(neo4j_only), "rejections": rejected, "neo4j_only": neo4j_only,
            "dual_write_form": dw,
            "nested_map_probe": {"statements": probe, "all_rejected": bool(probe) and all(x["rejected"] for x in probe)}}


# Read-backs: "accepted" is not proof. After the writes, read what they should have left. Each entry: name, statement,
# the rows that count as right (``good`` is also what the unit tests' fake answers).
def _edge_readback(name: str, rtype: str, from_label: str, from_id: str, to_label: str, to_id: str) -> Dict[str, Any]:
    to = (f"(:Project {{project_id: 'x'}})" if to_label == "Project"
          else f"(:{to_label} {{record_id: '{to_id}'}})")
    return {"name": name, "kind": "count", "from": from_id, "to": to_id, "type": rtype,
            "cypher": f"MATCH (:{from_label} {{record_id: '{from_id}'}})-[:{rtype}]->{to} RETURN count(*) AS c",
            "good": [{"c": 1}]}


READBACKS: List[Dict[str, Any]] = [
    # graph_sync's node upsert on Task x: every property kind, and the status graph_sync sets after the props
    {"name": "node_upsert", "kind": "exact",
     "cypher": f"MATCH (n:Task {{record_id: '{SUBJECT}'}}) RETURN n.title AS title, n.priority AS priority, "
               "n.score AS score, n.is_placeholder AS ph, n.tags AS tags, n.status AS status, n.description AS description",
     "good": [{"title": "t", "priority": 2, "score": 0.5, "ph": False, "tags": ["a", "b"], "status": "x",
               "description": None}]},
    # the backfill's node upsert writes ITS OWN node, so it cannot hide or fake the one above
    {"name": "backfill_node_upsert", "kind": "exact",
     "cypher": f"MATCH (n:Task {{record_id: '{BACKFILL_ID}'}}) RETURN n.title AS title, n.status AS status, "
               "n.is_placeholder AS ph",
     "good": [{"title": "backfill", "status": "open", "ph": False}]},
    {"name": "relationship_upsert", "kind": "rel_title",
     "cypher": f"MATCH ()-[r:ADVANCES_GENERATION {{source_id: '{SUBJECT}', target_id: '{OBJECT}'}}]->() "
               "RETURN count(r) AS c, max(r.title) AS title", "good": [{"c": 2, "title": "t"}]},
    {"name": "agent_node", "kind": "exact",
     "cypher": f"MATCH (n:AgentSession {{record_id: '{SUBJECT}'}}) RETURN n.title AS title, n.is_placeholder AS ph",
     "good": [{"title": "t", "ph": False}]},
    {"name": "recipe_run", "kind": "exact",
     "cypher": f"MATCH (n:RecipeRun {{record_id: '{SUBJECT}'}}) RETURN n.title AS title, "
               "n.gate_escalation_id AS gesc, n.gate_step_id AS gstep",
     "good": [{"title": "t", "gesc": "x", "gstep": "x"}]},
    {"name": "embedding_set", "kind": "exact",
     "cypher": f"MATCH (n:Task {{record_id: '{SUBJECT}'}}) RETURN n.embedding IS NOT NULL AS has, "
               "n.embedding_text_hash AS hash", "good": [{"has": True, "hash": "x"}]},
    {"name": "batched_upsert_property", "kind": "exact",
     "cypher": f"MATCH (n:Task {{record_id: '{BATCH_SUBJECT}'}}) RETURN n.title AS title, n.status AS status",
     "good": [{"title": "batched", "status": "x"}]},
    {"name": "project_exists", "kind": "count",
     "cypher": "MATCH (p:Project {project_id: 'x'}) RETURN count(p) AS c", "good": [{"c": 1}]},
]
# Edges, one read-back each, per-record (x to y) and batched (y to z) apart, so one can never hide the other
for _scope, _s, _o in (("per_record", SUBJECT, OBJECT), ("batched", BATCH_SUBJECT, BATCH_OBJECT)):
    READBACKS += [
        _edge_readback(f"belongs_to_{_scope}", "BELONGS_TO", "Task", _s, "Project", "x"),
        _edge_readback(f"child_of_{_scope}", "CHILD_OF", "Task", _s, "Task", _o),
        _edge_readback(f"related_to_{_scope}", "RELATED_TO", "Task", _s, "Task", _o),
        _edge_readback(f"addresses_{_scope}", "ADDRESSES", "Task", _s, "Issue", _o),
        _edge_readback(f"implements_{_scope}", "IMPLEMENTS", "Task", _s, "Feature", _o),
    ]
# after the DELETE shapes: the node the upsert read-back found is gone
DELETE_READBACK = {"name": "delete_effect", "kind": "exact",
                   "cypher": f"MATCH (n) WHERE n.record_id = '{SUBJECT}' AND (n:Task OR n:Issue OR "
                   "n:Feature OR n:Plan OR n:Lesson OR n:Document OR n:Generation OR n:Recipe OR n:RecipeRun OR "
                   "n:AgentIdentity OR n:AgentSession OR n:AgentCredential) RETURN count(n) AS c", "good": [{"c": 0}]}


def _readback_ok(name: str, rows: List[Dict[str, Any]]) -> bool:
    rb = [r for r in READBACKS + [DELETE_READBACK] if r["name"] == name][0]
    if rb["kind"] == "count":
        return len(rows) == 1 and (rows[0].get("c") or 0) >= 1
    if rb["kind"] == "rel_title":
        return len(rows) == 1 and (rows[0].get("c") or 0) >= 1 and rows[0].get("title") == "t"

    def drop_nulls(rs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:  # a null property is the same as an absent one
        return [{k: v for k, v in r.items() if v is not None} for r in rs]

    return drop_nulls(rows) == drop_nulls(rb["good"])


def run_readbacks(fn: GraphFunction, which: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    out = []
    for rb in (which if which is not None else READBACKS):
        try:
            rows = fn.query(rb["cypher"])
            out.append({"name": rb["name"], "ok": _readback_ok(rb["name"], rows), "rows": rows})
        except Exception as exc:  # noqa: BLE001
            out.append({"name": rb["name"], "ok": False, "error": str(exc)[:200]})
    return out


VEC_LABEL = "VecProbe"
VEC_QUERY = (f"CALL db.idx.vector.queryNodes('{VEC_LABEL}', 'embedding', 2, vecf32([1.0, 0.0, 0.0, 0.0])) "
             "YIELD node, score RETURN node.vid AS vid, score ORDER BY score")


REPLAY_SET = ("MATCH (n:%s {record_id: $rid}) SET n.embedding = $embedding, n.embedding_text_hash = $hash"
              % VEC_LABEL)


def vector_roundtrip(fn: GraphFunction) -> Dict[str, Any]:
    """A vector written by the dual-write replay's REWRITTEN statement (to_secondary_dialect: SET n.embedding =
    vecf32($embedding)) is found by a cosine vector index and one nearest-neighbour query."""
    steps: List[Dict[str, Any]] = []

    def step(name: str, cypher: str, params: Optional[Dict[str, Any]] = None) -> Any:
        try:
            rows = fn.query(cypher, params)
            steps.append({"name": name, "ok": True})
            return rows
        except Exception as exc:  # noqa: BLE001
            steps.append({"name": name, "ok": False, "error": str(exc)[:300]})
            return None

    try:
        rewrite = getattr(_seam_modules()[0], "to_secondary_dialect", None)
        if rewrite is None:
            raise RuntimeError("graph_repo has no to_secondary_dialect: the dual-write change (ENC-TSK-T85-0C) "
                               "is not on this tree")
        rewritten = rewrite(REPLAY_SET)
    except Exception as exc:  # noqa: BLE001
        return {"steps": [{"name": "load_replay_rewrite", "ok": False, "error": str(exc)[:300]}],
                "returned_vids": None, "ok": False}
    steps.append({"name": "replay_statement_rewritten", "ok": "vecf32($embedding)" in rewritten,
                  "cypher": rewritten})
    step("create_nodes", f"CREATE (:{VEC_LABEL} {{record_id: 'v1', vid: 1}}), (:{VEC_LABEL} {{record_id: 'v2', vid: 2}}), "
                         f"(:{VEC_LABEL} {{record_id: 'v3', vid: 3}})")
    step("create_index", f"CREATE VECTOR INDEX FOR (n:{VEC_LABEL}) ON (n.embedding) "
                         "OPTIONS {dimension: 4, similarityFunction: 'cosine'}")
    for rid, vec in (("v1", [1.0, 0.0, 0.0, 0.0]), ("v2", [0.0, 1.0, 0.0, 0.0]), ("v3", [0.9, 0.1, 0.0, 0.0])):
        step(f"replay_set_{rid}", rewritten, {"rid": rid, "embedding": vec, "hash": "h"})
    rows = step("nearest_neighbour", VEC_QUERY)
    order = [r.get("vid") for r in rows] if rows else None
    good = bool(rows) and order[:2] == [1, 3]  # nearest first: itself, then the near twin; the orthogonal one is out
    return {"steps": steps, "returned_vids": order, "ok": all(x["ok"] for x in steps) and good}


def statement_run(fn: GraphFunction, run_id: str) -> Dict[str, Any]:
    scratch = f"{fn.graph}-t83-0d-{run_id[:8]}"
    fn.graph = scratch
    evidence: Dict[str, Any] = {"command": "statement-run", "run_id": run_id, "graph": scratch, "checks": [],
                                "engine_stage_on_no_dual_write_sink": no_sink_functions()}
    try:
        version = fn.query("CALL dbms.procedures() YIELD name RETURN count(name) AS procedures")
        evidence["procedures_listed"] = version[0]["procedures"] if version else None
    except Exception as exc:  # noqa: BLE001 - informational only
        evidence["procedures_listed"] = f"unavailable: {str(exc)[:120]}"
    try:
        fn.query(FIXTURE)
        checks = evidence["checks"]
        checks.append(_check(
            "path_search_with_clause", PATH_STATEMENT,
            lambda: fn.query(PATH_STATEMENT, {"from_id": "A", "to_id": "C", "project_id": "x"}),
            # A-B-C and A-D-C are both two hops; neither may pass through the Project hub
            lambda rows: len(rows) == 1 and rows[0]["hops"] == 2 and "P" not in rows[0]["ids"]
            and rows[0]["ids"][0] == "A" and rows[0]["ids"][-1] == "C"))
        checks.append(_check(
            "pathway_walk_edge_triples", WALK_STATEMENT,
            lambda: fn.query(WALK_STATEMENT, {"rid": "A", "pid": "x", "rids": ["C", "D"]}),
            lambda rows: len(rows) == len(WALK_EXPECTED) and {(r["etype"], r["s"], r["e"]) for r in rows} == WALK_EXPECTED))
        checks.append(_check(
            "id_of_relationship_probe", ID_PROBE, lambda: fn.query(ID_PROBE),
            lambda rows: len(rows) == 1 and isinstance(rows[0]["rid"], int), required=False))
        forms = _falkordb_forms()
        checks.append(neighbors_check(fn, forms, "both", None, 2, "neighbors_falkordb_both"))
        checks.append(neighbors_check(fn, forms, "outgoing", ["RELATES_TO", "PARENT_OF"], 2,
                                      "neighbors_falkordb_outgoing_typed"))
        checks.append(watermark_check(fn, forms))
        checks.extend(node_id_read_checks(fn, forms))  # ENC-TSK-T87-0P: the reader's ids-then-nodes form
        checks.append(node_vector_projection_check(fn, forms))  # ENC-TSK-T87-0P: informative, the same read without the vector
        checks.extend(neighbour_cut_checks(fn))  # ENC-ISS-A36: the reader's neighbour and vector_search statements, run once for real
        checks.extend(vector_index_drop_checks(fn))  # ENC-TSK-T87-1F: options reported by the engine, the drop statement it accepts, the rebuild
        checks.extend(flow_weight_check(fn, forms))  # ENC-TSK-T85-0K
        checks.append(lookup_cost_check(fn, forms))  # informative, not required
        checks.append(_check(
            "path_search_depth_9", PATH_STATEMENT_DEPTH_9,
            lambda: fn.query(PATH_STATEMENT_DEPTH_9, {"from_id": "A", "to_id": "C", "project_id": "x"}),
            lambda rows: len(rows) == 1 and rows[0]["hops"] == 2 and "P" not in rows[0]["ids"]))
        vr = vector_roundtrip(fn)
        checks.append({"name": "vecf32_index_and_nearest_neighbour", "required": True, "ok": vr["ok"], "detail": vr})
        checks.extend(export_page_checks(fn))  # ENC-TSK-T85-0J: the exporter's page statements, proven on the engine before any export
        checks.extend(repair_shape_checks(fn))  # ENC-TSK-T85-0R: the repair's write shapes, proven on the engine before any apply
        try:
            import os as _os
            golden = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), GOLDEN_REL)
            shapes = load_shapes(golden)
            for stmt in seed_statements(shapes):
                fn.query(stmt)
            evidence["seeded_labels"] = len(seed_statements(shapes))
            evidence["statement_shapes"] = run_shapes(
                fn, shapes, rewrite=_seam_modules()[0].to_secondary_dialect,
                between=lambda: evidence.__setitem__("readbacks", run_readbacks(fn)),
                after_delete=lambda: evidence.__setitem__("delete_readback", run_readbacks(fn, [DELETE_READBACK])))
        except Exception as exc:  # noqa: BLE001 - the shapes are evidence, not a gate
            evidence["statement_shapes"] = {"error": str(exc)[:300]}
        # ENC-TSK-T87-0E: typed values, counters, version and the transaction op of the graph function. Last, on the run's own key: they empty the
        # key first, and the run's last step empties it again (the function has no drop operation, so no second key is left behind).
        # ENC-TSK-T87-0X: the stamped flow-weight checks empty the WHOLE scratch graph (they seed their own nodes), so they run here, behind every check that
        # needs the FIXTURE nodes (path_search_depth_9 is the last one) and behind the statement shapes, directly before read_flip_checks, which empties the
        # key first itself. Placed between the label-only flow checks and path_search_depth_9 they would have deleted the fixture that check needs.
        checks.extend(stamped_flow_weight_checks(fn, forms))  # the stamped texts that are live on gamma (ENC-TSK-T85-1B)
        checks.append(stamped_lookup_cost_check(fn, forms))  # informative, 100 labelled rows against 25 unlabelled rows
        checks.extend(read_flip_checks(fn))
    finally:
        try:
            fn.query("MATCH (n) DETACH DELETE n")
        except Exception as exc:  # noqa: BLE001
            evidence["cleanup_error"] = str(exc)[:200]
        # proof the scratch graph is empty (the key itself may remain: the function has no drop operation)
        try:
            n_nodes = fn.query("MATCH (n) RETURN count(n) AS c")
            n_rels = fn.query("MATCH ()-[r]->() RETURN count(r) AS c")
            evidence["scratch_after_cleanup"] = {"nodes": n_nodes[0]["c"] if n_nodes else None,
                                                 "relationships": n_rels[0]["c"] if n_rels else None}
        except Exception as exc:  # noqa: BLE001
            evidence["scratch_after_cleanup"] = {"error": str(exc)[:200]}
    empty = evidence.get("scratch_after_cleanup", {})
    evidence["scratch_empty"] = empty.get("nodes") == 0 and empty.get("relationships") == 0
    shapes = evidence.get("statement_shapes") or {}
    dw = shapes.get("dual_write_form")
    # a write shape the seam would replay (a caller with a sink) and the engine rejects fails the run; a run whose shape
    # step could not run at all (no dual_write_form) fails too, since the writes are then unproven
    readbacks = evidence.get("readbacks") or []
    deleted = evidence.get("delete_readback") or []
    evidence["readbacks_ok"] = (bool(readbacks) and all(r["ok"] for r in readbacks)
                                and bool(deleted) and all(r["ok"] for r in deleted))
    evidence["dual_write_writes_ok"] = dw is not None and not dw["gating_rejected"] and evidence["readbacks_ok"]
    evidence["passed"] = (all(c["ok"] for c in evidence["checks"] if c["required"]) and bool(evidence["checks"])
                          and evidence["scratch_empty"] and "cleanup_error" not in evidence
                          and evidence["dual_write_writes_ok"])
    return evidence


def probe(fn: GraphFunction, run_id: str) -> Dict[str, Any]:
    """The first proof the plane owes: the engine answers a caller that is not on its host."""
    scratch = f"{fn.graph}-probe-{run_id[:8]}"
    fn.graph = scratch
    ev: Dict[str, Any] = {"command": "probe", "run_id": run_id, "graph": scratch, "function": fn.name, "checks": []}
    t0 = time.perf_counter()
    try:
        fn.health()
        ev["checks"].append({"name": "health", "ok": True, "ms": round((time.perf_counter() - t0) * 1000.0, 1)})
    except Exception as exc:  # noqa: BLE001
        ev["checks"].append({"name": "health", "ok": False, "error": str(exc)[:300]})
    t1 = time.perf_counter()
    try:
        rows = fn.query("RETURN 1 AS one")
        ev["checks"].append({"name": "return_1", "ok": rows == [{"one": 1}], "rows": rows,
                             "ms": round((time.perf_counter() - t1) * 1000.0, 1)})
    except Exception as exc:  # noqa: BLE001
        ev["checks"].append({"name": "return_1", "ok": False, "error": str(exc)[:300]})
    try:
        fn.query("MATCH (n) DETACH DELETE n")  # leaves at most an empty scratch key
    except Exception as exc:  # noqa: BLE001
        ev["cleanup_error"] = str(exc)[:200]
    try:  # ENC-TSK-T85-0U: the host's memory headroom, numbers only (a function without op=memory fails this check, which is the signal to deploy it)
        numbers = fn.memory()
        verdict = memory_headroom(numbers)
        ev["memory"] = {**numbers, **{k: v for k, v in verdict.items() if k not in ("ok", "error")}}
        chk = {"name": "memory_headroom", "ok": verdict["ok"], "required": True}
        if verdict.get("error"):
            chk["error"] = verdict["error"]
        ev["checks"].append(chk)
    except Exception as exc:  # noqa: BLE001
        ev["checks"].append({"name": "memory_headroom", "ok": False, "required": True, "error": str(exc)[:300]})
    ev["passed"] = all(c["ok"] for c in ev["checks"])
    return ev


# ------------------------------------------------------------------------------------------------
# export-load
# ------------------------------------------------------------------------------------------------
def _read_ndjson_gz(data: bytes) -> Iterable[Dict[str, Any]]:
    with gzip.open(io.BytesIO(data), "rt", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                yield json.loads(line)


def _ident(value: str) -> str:
    if not IDENT_RE.match(value):
        raise ValueError(f"unsafe identifier in export: {value!r}")
    return f"`{value}`"


# The format is the WRITER's (backend/lambda/neo4j_backup/lambda_function.py: node_record, relationship_record, _run_export), read
# exactly. An unknown format fails with a clear message and is never guessed (the first dry run, 51563622623, failed because this
# loader guessed names the writer does not use). The tests build their files with the writer's own functions.
EXPORT_VERSION = 1
NODE_KEYS = ("eid", "labels", "properties")
REL_KEYS = ("eid", "type", "start_eid", "end_eid", "properties")
LATEST_KEYS = ("export_version", "env", "manifest_key", "manifest_sha256")
MANIFEST_KEYS = ("export_version", "env", "node_count", "rel_count", "per_label_counts", "per_type_counts", "files", "bucket", "prefix")
FILE_KEYS = ("key", "bytes", "sha256", "lines")


class ExportFormatError(ValueError):
    """The export is not in the format the writer produces; nothing was read past the point of the mismatch."""


# ENC-TSK-T85-0P: graph_sync's relationship edge upsert/delete name the label that _infer_label_from_id gives each end. This is a
# COPY of that function and its map (backend/lambda/graph_sync/lambda_function.py); a test loads the real one and compares them on
# every id shape, so a change there fails here. It exists only to COUNT, before a release, the nodes that function would not match.
_ID_PREFIX_TO_LABEL = {"TSK": "Task", "ISS": "Issue", "FTR": "Feature", "PLN": "Plan", "LSN": "Lesson", "DOC": "Document",
                       "GEN": "Generation", "REC": "Recipe", "RUN": "RecipeRun", "DPL": "DeploymentDecision",
                       "SES": "AgentSession", "AGT": "AgentIdentity"}


def infer_label_from_id(record_id: str) -> str:
    if not record_id:
        return ""
    parts = record_id.split("-")
    if parts[0].upper() == "DOC":
        return "Document"
    if parts[0].lower() == "comp":
        return "Component"
    if parts[0].upper() == "CRED":
        return "AgentCredential"
    if len(parts) < 2:
        return ""
    return _ID_PREFIX_TO_LABEL.get(parts[1].upper(), "")


class EdgeLabelCensus:
    """Counts only, no ids in the output. Per node: its record_id (bare, as graph_sync's _bare_id), its labels, the label inferred from it.
    differs: (label, inferred label) -> nodes, for a node that has labels and an inferred label it does not carry (the edge match
    by the inferred label would skip it). no_inference: label -> nodes whose id gives no label (their match stays label-less).
    more_than_one_label: record_ids that occur under more than one label (the label-less match reaches all of them today)."""

    def __init__(self) -> None:
        self.nodes = 0
        self.without_record_id = 0
        self.differs: Dict[str, int] = collections.defaultdict(int)
        self.no_inference: Dict[str, int] = collections.defaultdict(int)
        self.matches = 0
        self._labels_by_id: Dict[str, set] = collections.defaultdict(set)

    def add(self, labels: List[str], props: Dict[str, Any]) -> None:
        self.nodes += 1
        rid = props.get("record_id")
        if not isinstance(rid, str) or not rid:
            self.without_record_id += 1
            return
        rid = rid.split("#", 1)[-1]
        key = ":".join(sorted(labels)) or "(no label)"
        self._labels_by_id[rid].add(key)
        inferred = infer_label_from_id(rid)
        if not inferred:
            self.no_inference[key] += 1
        elif inferred in labels:
            self.matches += 1
        else:
            self.differs[f"{key} -> {inferred}"] += 1

    def summary(self) -> Dict[str, Any]:
        multi = sum(1 for v in self._labels_by_id.values() if len(v) > 1)
        return {"nodes": self.nodes, "nodes_without_record_id": self.without_record_id,
                "inferred_label_matches": self.matches,
                "label_differs_from_inferred": dict(sorted(self.differs.items())),
                "label_differs_total": sum(self.differs.values()),
                "no_label_inferred_by_label": dict(sorted(self.no_inference.items())),
                "record_ids_under_more_than_one_label": multi,
                "zero": sum(self.differs.values()) == 0 and multi == 0}


def _node_fields(row: Dict[str, Any]) -> Tuple[str, List[str], Dict[str, Any]]:
    missing = [k for k in NODE_KEYS if k not in row]
    if missing:
        raise ExportFormatError(f"export node row lacks {missing} (the writer's node_record has {list(NODE_KEYS)}; row keys: {sorted(row)})")
    if not isinstance(row["eid"], str) or not row["eid"]:
        raise ExportFormatError(f"export node row has no eid (row keys: {sorted(row)})")
    return row["eid"], list(row["labels"] or []), dict(row["properties"] or {})


def _rel_fields(row: Dict[str, Any]) -> Tuple[str, str, str, Dict[str, Any]]:
    missing = [k for k in REL_KEYS if k not in row]
    if missing:
        raise ExportFormatError(
            f"export relationship row lacks {missing} (the writer's relationship_record has {list(REL_KEYS)}; row keys: {sorted(row)})")
    if not row["type"] or not row["start_eid"] or not row["end_eid"]:
        raise ExportFormatError(f"export relationship row has an empty type or endpoint (row keys: {sorted(row)})")
    return str(row["type"]), str(row["start_eid"]), str(row["end_eid"]), dict(row["properties"] or {})


def _need(doc: Dict[str, Any], keys: Tuple[str, ...], what: str) -> None:
    missing = [k for k in keys if k not in doc]
    if missing:
        raise ExportFormatError(f"{what} lacks {missing} (the writer writes {list(keys)}; keys present: {sorted(doc)})")


def summarize_schema(schema: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """What the SOURCE graph has besides data, in the shape the engine side needs: constraints and indexes by name, type, label(s)
    and properties. ``ordinary_lookup_keys`` are the (label, properties) that a constraint or a range index covers on the source:
    the keys the second engine needs ordinary indexes on (the seam's MERGE and MATCH statements look nodes up by them)."""
    if not schema:
        return {"available": False}

    def pick(rows: Any) -> List[Dict[str, Any]]:
        out = []
        for r in rows or []:
            out.append({"name": r.get("name"), "type": r.get("type"), "entity": r.get("entityType"),
                        "labels_or_types": r.get("labelsOrTypes"), "properties": r.get("properties")})
        return out

    constraints, indexes = pick(schema.get("constraints")), pick(schema.get("indexes"))
    keys = sorted({(tuple(r["labels_or_types"] or []), tuple(r["properties"] or []))
                   for r in constraints + indexes
                   if str(r["type"] or "").upper() in ("UNIQUENESS", "NODE_KEY", "RANGE", "BTREE", "UNIQUE")
                   and r["labels_or_types"] and r["properties"]})
    return {"available": True, "constraints": constraints, "indexes": indexes,
            "ordinary_lookup_keys": [{"labels": list(k[0]), "properties": list(k[1])} for k in keys],
            "vector_index_count": sum(1 for r in indexes if str(r["type"] or "").upper() == "VECTOR"),
            "fulltext_index_count": sum(1 for r in indexes if str(r["type"] or "").upper() == "FULLTEXT"),
            "server": schema.get("server", {}).get("version")}


def read_source_schema(s3: Any, bucket: str, prefix: str, plane: str = "gamma") -> Dict[str, Any]:
    """Only latest.json -> manifest -> schema.json, each verified against what the writer recorded (no data file is downloaded)."""
    import hashlib

    latest_raw = s3.get_object(Bucket=bucket, Key=prefix + "latest.json")["Body"].read()
    latest = json.loads(latest_raw)
    _need(latest, LATEST_KEYS, "latest.json")
    if latest["export_version"] != EXPORT_VERSION or latest["env"] != plane:
        raise ExportFormatError(f"latest.json is export_version {latest['export_version']!r} env {latest['env']!r}, not {EXPORT_VERSION}/{plane!r}")
    manifest_raw = s3.get_object(Bucket=bucket, Key=latest["manifest_key"])["Body"].read()
    if hashlib.sha256(manifest_raw).hexdigest() != latest["manifest_sha256"]:
        raise ExportFormatError("the manifest's sha256 does not match latest.json's manifest_sha256")
    manifest = json.loads(manifest_raw)
    _need(manifest, MANIFEST_KEYS, "manifest.json")
    meta = (manifest["files"] or {}).get("schema")
    if not meta:
        raise ExportFormatError(f"manifest.files has no 'schema' (has {sorted(manifest['files'])})")
    _need(meta, ("key", "bytes", "sha256"), "manifest.files.schema")
    raw = s3.get_object(Bucket=bucket, Key=meta["key"])["Body"].read()
    if len(raw) != meta["bytes"] or hashlib.sha256(raw).hexdigest() != meta["sha256"]:
        raise ExportFormatError(f"schema file {meta['key']} does not match the manifest: not reading it")
    return summarize_schema(json.loads(raw))


RUN_TS_RE = re.compile(r"^\d{8}T\d{6}Z$")


def _stored_run_pointer(s3: Any, bucket: str, prefix: str, plane: str, run_ts: str) -> Dict[str, Any]:
    """What latest.json would say about one STORED run (ENC-TSK-T86): the manifest is read at the path the writer used for that
    run_ts. There is no pointer to compare the manifest's sha256 with, so the run is held to the path itself: the manifest is
    the run's commit marker and must name exactly this run's prefix. File sizes and sha256s are checked as for the latest run."""
    import hashlib

    if not RUN_TS_RE.match(run_ts):
        raise ExportFormatError(f"run_ts {run_ts!r} is not YYYYMMDDTHHMMSSZ")
    run_prefix = f"{prefix}{run_ts[:4]}/{run_ts[4:6]}/{run_ts[6:8]}/{run_ts}/"
    key = run_prefix + "manifest.json"
    raw = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    manifest = json.loads(raw)
    _need(manifest, MANIFEST_KEYS, "manifest.json")
    if manifest["prefix"] != run_prefix:
        raise ExportFormatError(f"manifest at {key} names prefix {manifest['prefix']!r}, not {run_prefix!r}")
    for name, meta in (manifest["files"] or {}).items():
        if not str((meta or {}).get("key", "")).startswith(run_prefix):
            raise ExportFormatError(f"manifest.files.{name} is outside the run's prefix {run_prefix!r}")
    return {"export_version": manifest["export_version"], "env": manifest["env"], "manifest_key": key,
            "manifest_sha256": hashlib.sha256(raw).hexdigest(), "run_ts": run_ts, "finished_at": manifest.get("finished_at"),
            "node_count": manifest["node_count"], "rel_count": manifest["rel_count"]}


def read_export(s3: Any, bucket: str, prefix: str, plane: str = "gamma", run_ts: str = "") -> Tuple[Dict[str, Any], bytes, bytes]:
    """latest.json (or, with ``run_ts``, that stored run) -> manifest -> the two files, each checked against what the writer recorded BEFORE a row is counted: the
    manifest's sha256 against latest.json's, each file's size and sha256 against manifest.files. Returns the evidence block,
    the nodes bytes and the relationships bytes."""
    import hashlib

    if run_ts:
        latest = _stored_run_pointer(s3, bucket, prefix, plane, run_ts)
    else:
        latest = json.loads(s3.get_object(Bucket=bucket, Key=prefix + "latest.json")["Body"].read())
    _need(latest, LATEST_KEYS, "latest.json")
    if latest["export_version"] != EXPORT_VERSION:
        raise ExportFormatError(f"latest.json export_version is {latest['export_version']!r}, this loader reads {EXPORT_VERSION}")
    if latest["env"] != plane:
        raise ExportFormatError(f"latest.json is for env {latest['env']!r}, not {plane!r}")
    manifest_raw = s3.get_object(Bucket=bucket, Key=latest["manifest_key"])["Body"].read()
    manifest_ok = hashlib.sha256(manifest_raw).hexdigest() == latest["manifest_sha256"]
    if not manifest_ok:
        raise ExportFormatError("the manifest's sha256 does not match latest.json's manifest_sha256 (the run changed or is torn)")
    manifest = json.loads(manifest_raw)
    _need(manifest, MANIFEST_KEYS, "manifest.json")
    if manifest["export_version"] != EXPORT_VERSION or manifest["env"] != plane:
        raise ExportFormatError(f"manifest export_version {manifest['export_version']!r} env {manifest['env']!r} is not {EXPORT_VERSION}/{plane!r}")
    if manifest["bucket"] != bucket:
        raise ExportFormatError(f"manifest names bucket {manifest['bucket']!r}, the loader reads {bucket!r}")
    files = manifest["files"]
    for name in ("nodes", "relationships"):
        if name not in files:
            raise ExportFormatError(f"manifest.files has no {name!r} (has {sorted(files)})")
        _need(files[name], FILE_KEYS, f"manifest.files.{name}")
    blobs: Dict[str, bytes] = {}
    # a stored run has no pointer: the comparison did not happen, and the evidence says so instead of saying it matched
    integrity: Dict[str, Any] = {"manifest_sha256_matches_latest": None if run_ts else manifest_ok}
    for name in ("nodes", "relationships"):
        meta = files[name]
        raw = s3.get_object(Bucket=bucket, Key=meta["key"])["Body"].read()
        ok_size = len(raw) == meta["bytes"]
        ok_sha = hashlib.sha256(raw).hexdigest() == meta["sha256"]
        integrity[name] = {"key": meta["key"], "bytes": len(raw), "size_matches": ok_size, "sha256_matches": ok_sha,
                           "lines_in_manifest": meta["lines"]}
        if not (ok_size and ok_sha):
            raise ExportFormatError(f"{name} file {meta['key']} does not match the manifest (bytes {len(raw)} vs {meta['bytes']}, "
                                    f"sha256 match {ok_sha}): not counting any row")
        blobs[name] = raw
    schema = None
    if "schema" in files:  # the writer records the source's constraints and indexes: read, verified, and reported (never loaded)
        _need(files["schema"], ("key", "bytes", "sha256"), "manifest.files.schema")
        sraw = s3.get_object(Bucket=bucket, Key=files["schema"]["key"])["Body"].read()
        s_ok = len(sraw) == files["schema"]["bytes"] and hashlib.sha256(sraw).hexdigest() == files["schema"]["sha256"]
        integrity["schema"] = {"key": files["schema"]["key"], "bytes": len(sraw), "size_and_sha256_match": s_ok}
        if not s_ok:
            raise ExportFormatError(f"schema file {files['schema']['key']} does not match the manifest: not reading it")
        schema = json.loads(sraw)
    block = {"schema": schema, "latest": {k: latest.get(k) for k in ("run_ts", "finished_at", "node_count", "rel_count", "manifest_key")},
             "integrity": integrity, "manifest": manifest}
    return block, blobs["nodes"], blobs["relationships"]


VECTOR_MIN_DIM = 32  # a list of at least this many numbers is treated as an embedding


def _seam_modules() -> Tuple[Any, Any]:
    """graph_sync's graph_repo and embedding modules (stdlib-only at import), so the index definition and the
    replay rewrite are DERIVED from the code that writes embeddings, not copied."""
    import os as _os

    here = _os.path.dirname(_os.path.abspath(__file__))
    d = _os.path.normpath(_os.path.join(here, "..", "..", "backend", "lambda", "graph_sync"))
    if d not in sys.path:
        sys.path.insert(0, d)
    import embedding  # type: ignore[import-not-found]
    import graph_repo  # type: ignore[import-not-found]

    return graph_repo, embedding


def _falkordb_forms() -> Any:
    """graph_query_api/falkordb_forms.py (stdlib only), loaded by path so the check runs the SAME statement text the
    function sends, without putting that folder on sys.path (it holds a lambda_function.py of its own)."""
    import importlib.util
    import os as _os

    here = _os.path.dirname(_os.path.abspath(__file__))
    path = _os.path.normpath(_os.path.join(here, "..", "..", "backend", "lambda", "graph_query_api", "falkordb_forms.py"))
    spec = importlib.util.spec_from_file_location("falkordb_forms", path)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


FIXTURE_EDGE_RE = re.compile(r"\((\w)\)-\[:(\w+)\]->\((\w)\)")


def fixture_edges() -> List[Tuple[str, str, str]]:
    return [(t, a.upper(), b.upper()) for a, t, b in FIXTURE_EDGE_RE.findall(FIXTURE)]


def neighbors_check(fn: GraphFunction, forms: Any, direction: str, types: Optional[List[str]], depth: int,
                    name: str) -> Dict[str, Any]:
    """Run the FalkorDB neighbours form on the fixture and compare it with the reference semantics: the same neighbours, the
    same path variants per neighbour, nearest first."""
    left, right = {"outgoing": ("-", "->"), "incoming": ("<-", "-")}.get(direction, ("-", "-"))
    cypher = forms.neighbors_cypher(left, right, "|".join(types) if types else None, depth,
                                    returns="neighbor.record_id AS nid, start.record_id AS sid, path_lists")
    want = forms.reference_neighbors(fixture_edges(), "A", depth, direction, types)

    def expect(rows: List[Dict[str, Any]]) -> bool:
        got: Dict[str, Dict[str, Any]] = {}
        dists: List[int] = []
        for r in rows:
            paths = {tuple((m["type"], m["start"], m["end"]) for m in pl) for pl in (r.get("path_lists") or [])}
            if r.get("sid") != "A" or r.get("nid") in got or not paths:
                return False
            got[r["nid"]] = {"dist": min(len(p) for p in paths), "paths": paths}
            dists.append(got[r["nid"]]["dist"])
        return (got == want and dists == sorted(dists)  # nearest first
                and len(rows) == len(want))

    return _check(name, cypher, lambda: fn.query(cypher, {"record_id": "A", "project_id": "x", "limit": 100}), expect)


def watermark_check(fn: GraphFunction, forms: Any) -> Dict[str, Any]:
    stmt = "MERGE (m:GdsProjectionMeta {name: $name}) " + forms.WATERMARK_FALKORDB_SET
    read = "MATCH (m:GdsProjectionMeta {name: 'fwr-probe'}) RETURN m.last_watermark_epoch_ms AS wm, m.last_refresh AS lr"

    def run() -> List[Dict[str, Any]]:
        fn.query(stmt, {"name": "fwr-probe", "epoch_ms": 1234567890123})
        return fn.query(read)

    return _check("watermark_write_without_datetime", stmt, run,
                  lambda rows: len(rows) == 1 and rows[0].get("wm") == 1234567890123 and rows[0].get("lr") == 1234567890123)


FLOW_SEED = ("CREATE (:FlowT {record_id: 'FA'}), (:FlowT {record_id: 'FB'}), (:FlowT {record_id: 'FC'}), (:FlowT {record_id: 'FD'}), "
             "(:FlowT {record_id: 'FE'}), (:FlowT {record_id: 'FF'})")
FLOW_EDGES = ("MATCH (a:FlowT {record_id: 'FA'}), (b:FlowT {record_id: 'FB'}), (c:FlowT {record_id: 'FC'}), (d:FlowT {record_id: 'FD'}), "
              "(e:FlowT {record_id: 'FE'}), (f:FlowT {record_id: 'FF'}) "
              "CREATE (a)-[:RELATED_TO]->(b), (c)-[:RELATED_TO]->(d), (e)-[:OTHER_KIND]->(f)")
# ENC-TSK-T87-0P: the whole-node reads of graph_query_api on the function engine (ids first, then the nodes by id). The plain statements
# are the Neo4j-path texts of _query_traversal (direction down) and _query_keyword (with a record type); the forms are built by
# falkordb_forms.traversal_ids_cypher / keyword_ids_cypher / NODES_BY_ENGINE_IDS_CYPHER, the text the reader sends.
ID_READ_SEED = ("CREATE (a:IdT {record_id: 'IA', project_id: 'x', title: 'alpha seam', embedding: [0.1, 0.2]}), "
                "(b:IdT {record_id: 'IB', project_id: 'x', title: 'beta'}), "
                "(c:IdT {record_id: 'IC', project_id: 'x', title: 'gamma', embedding: [0.3, 0.4]}), "
                "(a)-[:RELATES_TO]->(b), (b)-[:RELATES_TO]->(c)")
ID_READ_TRAVERSAL = ("MATCH path = (child)-[:RELATES_TO*1..2]->(start) WHERE start.record_id = $record_id AND start.project_id = $project_id "
                     "UNWIND nodes(path) AS n RETURN DISTINCT n")
ID_READ_KEYWORD = ("MATCH (n:IdT) WHERE n.project_id = $project_id AND (toLower(n.title) CONTAINS toLower($search_query) "
                   "OR n.record_id CONTAINS toUpper($search_query)) OPTIONAL MATCH (n)-[r]-(neighbor) "
                   "WHERE neighbor.project_id = $project_id RETURN DISTINCT n, collect(DISTINCT neighbor) AS neighbors LIMIT $limit")


def _node_props(cell: Any) -> Dict[str, Any]:
    return dict(cell.get("properties") or {}) if isinstance(cell, dict) else {}


def node_id_read_checks(fn: GraphFunction, forms: Any) -> List[Dict[str, Any]]:
    """The reader's two-step form returns the same nodes, with every property, as the plain statement of the Neo4j path."""

    def seed() -> None:
        fn.query("MATCH (n:IdT) DETACH DELETE n")
        fn.query(ID_READ_SEED)

    def by_ids(ids: List[Any]) -> Dict[Any, Dict[str, Any]]:
        return {r["nid"]: _node_props(r["n"]) for r in fn.query(forms.NODES_BY_ENGINE_IDS_CYPHER, {"ids": ids})}

    ids_stmt = forms.traversal_ids_cypher(ID_READ_TRAVERSAL)
    kw_stmt = forms.keyword_ids_cypher(ID_READ_KEYWORD)

    def traversal() -> List[Dict[str, Any]]:
        seed()
        params = {"record_id": "IC", "project_id": "x"}
        plain = sorted(_node_props(r["n"]).get("record_id") for r in fn.query(ID_READ_TRAVERSAL, params))
        ids = [r["nid"] for r in fn.query(ids_stmt, dict(params, limit=9999))]
        got = by_ids(ids)
        return [{"plain": plain, "form": sorted(p.get("record_id") for p in got.values()), "n": len(ids),
                 "has_embedding": sorted(p.get("record_id") for p in got.values() if "embedding" in p)}]

    def keyword() -> List[Dict[str, Any]]:
        seed()
        params = {"project_id": "x", "search_query": "seam", "limit": 100}
        plain = [(_node_props(r["n"]).get("record_id"), sorted(_node_props(x).get("record_id") for x in r["neighbors"]))
                 for r in fn.query(ID_READ_KEYWORD, params)]
        rows = fn.query(kw_stmt, params)
        got = by_ids([r["nid"] for r in rows] + [i for r in rows for i in (r["nbrs"] or [])])
        form = [(got[r["nid"]].get("record_id"), sorted(got[i].get("record_id") for i in (r["nbrs"] or []))) for r in rows]
        return [{"plain": plain, "form": form}]

    return [
        _check("node_ids_traversal_then_nodes", ids_stmt, traversal,
               lambda rows: len(rows) == 1 and rows[0]["plain"] == rows[0]["form"] == ["IA", "IB", "IC"] and rows[0]["n"] == 3
               and rows[0]["has_embedding"] == ["IA", "IC"]),
        _check("node_ids_keyword_then_nodes", kw_stmt, keyword,
               lambda rows: len(rows) == 1 and rows[0]["plain"] == rows[0]["form"] == [("IA", ["IB"])]),
    ]



ID_READ_WIDE_SEED = ("UNWIND range(1, 50) AS i CREATE (:IdW {record_id: 'W' + toString(i), project_id: 'x', title: 'wide', "
                     "embedding: [x IN range(0, 255) | x * 0.0123456]})")


def node_vector_projection_check(fn: GraphFunction, forms: Any) -> Dict[str, Any]:
    """INFORMATIVE (not required): does a map projection leave the vector out of a by-id node read, and how many reply bytes and how much time
    do the two forms take on 50 nodes with a 256-number vector? The reader does not use it; if it works the chunk can grow."""
    import json as _json

    def timed(cypher: str, ids: List[Any]) -> Dict[str, Any]:
        t0 = time.perf_counter()
        rows = fn.query(cypher, {"ids": ids})
        return {"rows": rows, "ms": round((time.perf_counter() - t0) * 1000.0, 1), "bytes": len(_json.dumps(rows, default=str))}

    def run() -> List[Dict[str, Any]]:
        fn.query("MATCH (n:IdW) DETACH DELETE n")
        fn.query(ID_READ_WIDE_SEED)
        ids = [r["nid"] for r in fn.query("MATCH (n:IdW) RETURN id(n) AS nid ORDER BY nid")]
        whole = timed(forms.NODES_BY_ENGINE_IDS_CYPHER, ids)
        out: Dict[str, Any] = {"nodes": len(ids), "whole_bytes": whole["bytes"], "whole_ms": whole["ms"]}
        try:
            proj = timed(forms.NODES_BY_ENGINE_IDS_NO_VECTOR_CYPHER, ids)
        except Exception as exc:  # noqa: BLE001 - the form being refused is the answer
            out["projection_error"] = str(exc)[:300]
            return [out]
        by_whole = {r["nid"]: _node_props(r["n"]) for r in whole["rows"]}
        same_other = all({k: v for k, v in by_whole.get(r["nid"], {}).items() if k != "embedding"}
                         == {k: v for k, v in (r.get("p") or {}).items() if k != "embedding"} for r in proj["rows"])
        out.update(projection_bytes=proj["bytes"], projection_ms=proj["ms"], rows_equal=len(proj["rows"]) == len(whole["rows"]),
                   vector_left_out=all(not (r.get("p") or {}).get("embedding") for r in proj["rows"]), other_properties_equal=same_other)
        return [out]

    return _check("node_read_without_vector_projection", forms.NODES_BY_ENGINE_IDS_NO_VECTOR_CYPHER, run,
                  lambda rows: len(rows) == 1 and "projection_error" not in rows[0] and rows[0]["rows_equal"] and rows[0]["vector_left_out"]
                  and rows[0]["other_properties_equal"] and rows[0]["projection_bytes"] < rows[0]["whole_bytes"], required=False)



# ------------------------------------------------------------------------------------------------
# ENC-TSK-T87-0Q (ENC-ISS-A36): the exact nearest neighbours from the stored vectors against the index's, INFORMATIVE and read only.
# The dedup signal counts, per node, its nearest 25 neighbours at score >= 0.95 (score = (1 + cosine) / 2, the Neo4j scale). Neo4j asks the
# index for 25 results (the node itself is one of them, so at most 24 neighbours) and filters afterwards; the function engine asks for
# min(25 * 5 + 20, 1000) = 145 candidates, filters, and keeps the nearest 25. This check computes the exact list from the vectors and says
# which of the two shapes each index follows. It never prints a vector: only ids, counts and scores.
# ------------------------------------------------------------------------------------------------
VECTOR_TOPK_K = 25
VECTOR_TOPK_THRESHOLD = 0.95
VECTOR_TOPK_FETCH = 145            # graph_repo.NEIGHBORS_PAGE_QUERY: min(k * 5 + 20, 1000)
VECTOR_TOPK_POOL = 150             # nodes whose exact lists are computed to find the sample
VECTOR_TOPK_PER_CLASS = 12         # nodes sampled per class (full list, partial list, none)
VECTOR_TOPK_PAGE = 100             # nodes per read: about 0.6 MB a reply at 256 numbers, far below the row limit
VECTOR_TOPK_VECTOR_READ = ("MATCH (n:`{label}`) WHERE n.embedding IS NOT NULL AND id(n) >= $after "
                           "RETURN id(n) AS eid, n.record_id AS rid, n.project_id AS pid, n.superseded_by AS sup, n.embedding AS emb ORDER BY eid LIMIT $page")
VECTOR_TOPK_TIE = 1e-6             # scores this close to the lowest score of the other list: which of them falls inside the cut is arbitrary
VECTOR_TOPK_INDEX_READ = ("MATCH (n:`{label}` {{record_id: $rid, project_id: $pid}}) "
                          "CALL db.idx.vector.queryNodes('{label}', 'embedding', $fetch, n.embedding) YIELD node AS m, score "
                          "WHERE m.record_id <> n.record_id AND m.project_id = $pid AND m.superseded_by IS NULL "
                          "RETURN m.record_id AS b, 1.0 - score / 2.0 AS s ORDER BY s DESC")
VECTOR_TOPK_INDEXES = "CALL db.indexes()"


def reader_neighbors_statement(label: str = "Task") -> str:
    """The function engine's neighbour statement AS THE READER SENDS IT (graph_repo.NEIGHBORS_PAGE_QUERY, after ENC-ISS-A36), narrowed to one node by
    replacing only its page border; a copy here would keep measuring an old shape."""
    graph_repo = _seam_modules()[0]
    border = "n.record_id > $after AND n.record_id <= $last"
    text = graph_repo.NEIGHBORS_PAGE_QUERY
    if border not in text:
        raise RuntimeError("graph_repo.NEIGHBORS_PAGE_QUERY no longer has the page border this check narrows: the check must be updated")
    return text.format(label=label, prop="embedding").replace(border, "n.record_id = $rid")


def reader_vector_search(label: str, k: int) -> Tuple[str, int]:
    """The statement and the candidate count of the function engine's vector_search (graph_repo.vector_search_statement), with the project and
    superseded filters the hybrid ranks use."""
    graph_repo = _seam_modules()[0]
    statement, fetch = graph_repo.vector_search_statement(label, "embedding", True, True, "record_id")
    return statement, fetch(k)


def _unit_vector(v: Any) -> Optional[List[float]]:
    try:
        xs = [float(x) for x in v]
    except (TypeError, ValueError):
        return None
    norm = sum(x * x for x in xs) ** 0.5
    return [x / norm for x in xs] if norm > 0 and xs else None


def exact_top_k(units: Dict[str, List[float]], rid: str, k: int = VECTOR_TOPK_K) -> List[Tuple[str, float]]:
    """The k nearest OTHER nodes by (1 + cosine) / 2, nearest first, ties by id: the reference list."""
    q = units[rid]
    scored = [(r, (1.0 + sum(a * b for a, b in zip(q, u))) / 2.0) for r, u in units.items() if r != rid]
    scored.sort(key=lambda t: (-t[1], t[0]))
    return scored[:k]


def _topk_sample(units: Dict[str, List[float]], threshold: float, k: int, pool: int, per_class: int) -> Dict[str, List[Tuple[str, List[Tuple[str, float]]]]]:
    """A fixed sample (the first ``pool`` ids by sha1 of the id) split in three classes by how many neighbours the exact list holds at the
    threshold: full (k of them: the lists inside a large duplicate component), partial (1 to k - 1), none."""
    order = sorted(units, key=lambda r: hashlib.sha1(r.encode()).hexdigest())[:pool]
    classes: Dict[str, List[Tuple[str, List[Tuple[str, float]]]]] = {"full": [], "partial": [], "none": []}
    for rid in order:
        ex = exact_top_k(units, rid, k)
        n = sum(1 for _, sc in ex if sc >= threshold)
        cls = "full" if n >= k else ("partial" if n > 0 else "none")
        if len(classes[cls]) < per_class:
            classes[cls].append((rid, ex))
    return classes


def _list_stats(exact: List[Tuple[str, float]], other: List[Tuple[str, float]], threshold: Optional[float], k: int, pairs: bool = False) -> Dict[str, Any]:
    """Overlap of the neighbours at the threshold (all k with threshold None), the share of the exact list found, the lowest score of each
    list, and the score difference per common pair. A missing neighbour is a TIE when its score is within VECTOR_TOPK_TIE of the lowest score of
    the other list, an extra one when its score is within that of the lowest score of the exact list: which of equal scores falls inside a cut is
    arbitrary, so only "beyond ties" counts as a real miss or a real extra. With pairs=True the result also carries pair_diffs: the score difference of every
    common pair as {record id: difference rounded to 6 places} (ENC-TSK-T87-0Q criterion 3; numbers with ids, no vector)."""
    e = {r: sc for r, sc in exact[:k] if threshold is None or sc >= threshold}
    o = {r: sc for r, sc in other[:k] if threshold is None or sc >= threshold}
    common = set(e) & set(o)
    diffs = [abs(e[r] - o[r]) for r in common]
    low_o, low_e = (min(o.values()) if o else None), (min(e.values()) if e else None)
    miss = set(e) - set(o)
    extra = set(o) - set(e)
    miss_ties = sum(1 for r in miss if low_o is not None and abs(e[r] - low_o) <= VECTOR_TOPK_TIE)
    extra_ties = sum(1 for r in extra if low_e is not None and abs(o[r] - low_e) <= VECTOR_TOPK_TIE)
    out = {"exact_n": len(e), "index_n": len(o), "common": len(common), "share_found": round(len(common) / len(e), 4) if e else None,
            "share_found_with_ties": round((len(common) + miss_ties) / len(e), 4) if e else None,
            "missing": len(miss), "missing_ties": miss_ties, "missing_beyond_ties": len(miss) - miss_ties,
            "extra": len(extra), "extra_ties": extra_ties, "extra_beyond_ties": len(extra) - extra_ties,
            "lowest_exact": round(low_e, 6) if low_e is not None else None, "lowest_index": round(low_o, 6) if low_o is not None else None,
            "max_score_diff": round(max(diffs), 6) if diffs else None}
    if pairs:
        out["pair_diffs"] = {r: round(abs(e[r] - o[r]), 6) for r in sorted(common)}
    return out


def reference_cut_first(nodes: List[Tuple[int, str, Any, Any, List[float]]], q: List[float], k: int, project_id: str, threshold: Optional[float],
                        drop_rid: Optional[str] = None) -> List[Tuple[str, float]]:
    """The reference list of a statement that cuts first: the exact nearest k over ALL nodes of the label with an embedding (other projects and
    superseded nodes and the node itself included), cut at k, THEN the project, superseded and self filters and the threshold (no threshold with
    None). ``nodes`` are (engine id, record id, project, superseded_by, unit vector); equal scores are ordered by engine id. A node is live when its
    superseded_by IS NULL (None only), as in every statement of the reader: an empty string is NOT live."""
    scored = sorted(((((1.0 + sum(a * b for a, b in zip(q, u))) / 2.0), eid, rid, pid, sup) for eid, rid, pid, sup, u in nodes), key=lambda t: (-t[0], t[1]))
    return [(rid, sc) for sc, eid, rid, pid, sup in scored[:k]
            if pid == project_id and sup is None and rid != drop_rid and (threshold is None or sc >= threshold)]


def read_label_nodes(fn: Any, label: str, project_id: str) -> Tuple[List[Tuple[int, str, Any, Any, List[float]]], Dict[str, List[float]], int]:
    """ALL nodes of the label with an embedding (all projects, superseded included), a page of VECTOR_TOPK_PAGE by node id: (engine id, record id, project,
    superseded_by, unit vector), the live ones of the project by record id, and the number of pages. Read only; the reply of a page is about 0.6 MB."""
    lab = _ident(label).strip("`")
    allnodes: List[Tuple[int, str, Any, Any, List[float]]] = []
    units: Dict[str, List[float]] = {}
    after, pages = 0, 0
    page_q = VECTOR_TOPK_VECTOR_READ.format(label=lab)
    while True:
        rows = fn.query(page_q, {"after": after, "page": VECTOR_TOPK_PAGE})
        pages += 1
        for r in rows:
            u = _unit_vector(r.get("emb"))
            if u is not None and r.get("rid"):
                allnodes.append((int(r["eid"]), str(r["rid"]), r.get("pid"), r.get("sup"), u))
                if r.get("pid") == project_id and r.get("sup") is None and str(r["rid"]) not in units:
                    units[str(r["rid"])] = u
        if len(rows) < VECTOR_TOPK_PAGE:
            break
        after = int(rows[-1]["eid"]) + 1
    return allnodes, units, pages


def vector_top_k_evidence(fn: Any, label: str = "Task", project_id: str = "enceladus", export_vectors: Optional[Dict[str, List[float]]] = None,
                          k: int = VECTOR_TOPK_K, threshold: float = VECTOR_TOPK_THRESHOLD, pool: int = VECTOR_TOPK_POOL,
                          per_class: int = VECTOR_TOPK_PER_CLASS, fetch: int = VECTOR_TOPK_FETCH,
                          nodes_read: Optional[Tuple[List[Any], Dict[str, List[float]], int]] = None) -> Dict[str, Any]:
    """FalkorDB: the vectors are read through the function a page at a time (read only), the exact top k is computed here, and the index is
    asked twice per sampled node: with k results (the shape Neo4j's statement has) and with 145 (the shape of the function engine's).
    ``export_vectors`` (rid -> vector, from the Neo4j export the plane already reads) gives the exact list of the Neo4j side the same way."""
    lab = _ident(label).strip("`")
    t0 = time.perf_counter()
    allnodes, units, pages = nodes_read if nodes_read is not None else read_label_nodes(fn, lab, project_id)
    ev_units = {r: u for r, v in (export_vectors or {}).items() if (u := _unit_vector(v)) is not None}
    out: Dict[str, Any] = {"label": label, "project_id": project_id, "k": k, "threshold": threshold, "fetch_function_engine": fetch,
                           "vectors_read": len(units), "vectors_read_all_projects": len(allnodes), "read_pages": pages, "export_vectors": len(ev_units) if export_vectors is not None else None,
                           "classes": {}, "nodes": []}
    if len(units) < 2:
        out["note"] = "fewer than two vectors: nothing to compare"
        return out
    sample = _topk_sample(units, threshold, k, pool, per_class)
    index_q = VECTOR_TOPK_INDEX_READ.format(label=lab)
    reader_q = reader_neighbors_statement(lab)
    vs_q, vs_fetch = reader_vector_search(lab, k)
    for cls, items in sample.items():
        agg = {"nodes": 0, "exact_n": 0, "exact_n_k_minus_1": 0, "index_k_n": 0, "index_fetch_n": 0, "common_k": 0, "common_fetch": 0,
               "missing_k": 0, "missing_fetch": 0, "extra_k": 0, "extra_fetch": 0, "max_score_diff": 0.0, "export_exact_common": 0, "export_exact_n": 0,
               "export_max_score_diff": 0.0, "reader_exact_n": 0, "reader_n": 0, "reader_common": 0, "reader_missing": 0,
               "reader_missing_beyond_ties": 0, "reader_extra": 0, "reader_extra_beyond_ties": 0, "reader_max_score_diff": 0.0,
               "vs_exact_n": 0, "vs_n": 0, "vs_common": 0, "vs_missing": 0, "vs_missing_beyond_ties": 0, "vs_extra": 0, "vs_extra_beyond_ties": 0,
               "vs_max_score_diff": 0.0}
        for rid, exact in items:
            by_k = [(r["b"], float(r["s"])) for r in fn.query(index_q, {"rid": rid, "pid": project_id, "fetch": k})]
            by_fetch = [(r["b"], float(r["s"])) for r in fn.query(index_q, {"rid": rid, "pid": project_id, "fetch": fetch})]
            sk, sf = _list_stats(exact, by_k, threshold, k, True), _list_stats(exact, by_fetch, threshold, k)
            ref_n = reference_cut_first(allnodes, units[rid], k, project_id, threshold, drop_rid=rid)     # the reference follows the statement's rule
            ref_s = reference_cut_first(allnodes, units[rid], k, project_id, None)
            reader = [(r["b"], float(r["score"])) for r in fn.query(reader_q, {"pid": project_id, "rid": rid, "fetch": fetch, "k": k, "thr": threshold})]
            sr = _list_stats(ref_n, reader, None, 10 ** 6, True)
            vs = [(r["rid"], 1.0 - float(r["dist"]) / 2.0) for r in fn.query(vs_q, {"k": k, "fetch": vs_fetch, "vec": units[rid], "pid": project_id})]
            ssearch = _list_stats(ref_s, sorted(vs, key=lambda t: -t[1]), None, 10 ** 6, True)
            n_k1 = sum(1 for _, sc in exact[:k - 1] if sc >= threshold)     # the Neo4j shape: k results include the node itself
            row = {"id": rid, "class": cls, "exact_n": sk["exact_n"], "exact_n_if_k_minus_1": n_k1, "index_with_k": sk, "index_with_145": sf,
                   "reader_neighbors": sr, "vector_search": ssearch}
            if rid in ev_units:
                ex_exp = exact_top_k(ev_units, rid, k)
                se = _list_stats(exact, ex_exp, threshold, k)
                row["export_exact"] = se
                agg["export_exact_common"] += se["common"]
                agg["export_exact_n"] += se["exact_n"]
                agg["export_max_score_diff"] = max(agg["export_max_score_diff"], se["max_score_diff"] or 0.0)
            out["nodes"].append(row)
            agg["reader_exact_n"] += sr["exact_n"]
            agg["reader_n"] += sr["index_n"]
            agg["reader_common"] += sr["common"]
            agg["reader_missing"] += sr["missing"]
            agg["reader_missing_beyond_ties"] += sr["missing_beyond_ties"]
            agg["reader_extra"] += sr["extra"]
            agg["reader_extra_beyond_ties"] += sr["extra_beyond_ties"]
            agg["reader_max_score_diff"] = max(agg["reader_max_score_diff"], sr["max_score_diff"] or 0.0)
            agg["vs_exact_n"] += ssearch["exact_n"]
            agg["vs_n"] += ssearch["index_n"]
            agg["vs_common"] += ssearch["common"]
            agg["vs_missing"] += ssearch["missing"]
            agg["vs_missing_beyond_ties"] += ssearch["missing_beyond_ties"]
            agg["vs_extra"] += ssearch["extra"]
            agg["vs_extra_beyond_ties"] += ssearch["extra_beyond_ties"]
            agg["vs_max_score_diff"] = max(agg["vs_max_score_diff"], ssearch["max_score_diff"] or 0.0)
            agg["nodes"] += 1
            agg["exact_n"] += sk["exact_n"]
            agg["exact_n_k_minus_1"] += n_k1
            agg["index_k_n"] += sk["index_n"]
            agg["index_fetch_n"] += sf["index_n"]
            for tag, st in (("k", sk), ("fetch", sf)):
                agg["common_" + tag] += st["common"]
                agg["missing_" + tag] += st["missing"]
                agg["extra_" + tag] += st["extra"]
                agg["max_score_diff"] = max(agg["max_score_diff"], st["max_score_diff"] or 0.0)
        agg["reader_share_found"] = round(agg["reader_common"] / agg["reader_exact_n"], 4) if agg["reader_exact_n"] else None
        agg["vs_share_found"] = round(agg["vs_common"] / agg["vs_exact_n"], 4) if agg["vs_exact_n"] else None
        out["classes"][cls] = agg
    try:
        idx = [r for r in fn.query(VECTOR_TOPK_INDEXES) if lab in json.dumps(r, default=str)]
        out["index_rows"] = [json.dumps(r, default=str)[:300] for r in idx[:5]]
    except Exception as exc:  # noqa: BLE001 - informative
        out["index_rows_error"] = str(exc)[:200]
    out["ms"] = round((time.perf_counter() - t0) * 1000.0, 1)
    return out


def export_vectors_for(s3: Any, bucket: str, prefix: str, label: str, project_id: str, run_ts: str = "") -> Dict[str, List[float]]:
    """rid -> vector of the Neo4j export's nodes with this label and project that are not superseded (read only; the export is already read by the plane)."""
    _, nodes_raw, _ = read_export(s3, bucket, prefix, "gamma", run_ts)
    out: Dict[str, List[float]] = {}
    for row in _read_ndjson_gz(nodes_raw):
        _, labels, props = _node_fields(row)
        if label in (labels or []) and props.get("project_id") == project_id and props.get("superseded_by") in (None, "") \
                and props.get("record_id") and _is_vector(props.get("embedding")):
            out[str(props["record_id"])] = props["embedding"]
    return out



# ENC-ISS-A36: the reader's two vector statements, executed once for real on the scratch graph (the map with a null value inside collect, the UNWIND form,
# the cut at k before the filters). Six nodes of one label at growing angles from the query node; a node of another project and a superseded node sit
# INSIDE the nearest k, so a statement that filters before it cuts returns one neighbour more than a statement that cuts first.
NB_LABEL = "NbT"
NB_ANGLES = (("N", "x", None, 0.00), ("A", "x", None, 0.02), ("X", "y", None, 0.03), ("B", "x", None, 0.04), ("S", "x", "N", 0.05), ("C", "x", None, 0.06))
NB_K = 4


def _nb_vec(angle: float) -> List[float]:
    import math
    return [math.cos(angle), math.sin(angle), 0.0, 0.0]


def neighbour_cut_checks(fn: GraphFunction, wait_s: Optional[float] = None, sleep: Callable[[float], None] = time.sleep,
                         clock: Callable[[], float] = time.monotonic) -> List[Dict[str, Any]]:
    """Run graph_repo.NEIGHBORS_PAGE_QUERY and graph_repo.vector_search_statement as the reader sends them. Cut at k = 4 first: the nearest four of N are N, A,
    X (other project), B; the filters leave A and B (neighbours) or N, A, B (vector_search). A filter-first statement would also return C."""
    graph_repo = _seam_modules()[0]

    def seed() -> None:
        fn.query(f"MATCH (n:{NB_LABEL}) DETACH DELETE n")
        for rid, proj, sup, ang in NB_ANGLES:
            props = "record_id: $rid, project_id: $pid, embedding: vecf32($v)" + (", superseded_by: $sup" if sup else "")
            params = {"rid": rid, "pid": proj, "v": _nb_vec(ang)}
            if sup:
                params["sup"] = sup
            fn.query(f"CREATE (:{NB_LABEL} {{{props}}})", params)
        try:
            fn.query(f"CREATE VECTOR INDEX FOR (n:{NB_LABEL}) ON (n.embedding) OPTIONS {{dimension: 4, similarityFunction: 'cosine'}}")
        except Exception as exc:  # noqa: BLE001
            if "already" not in error_head(exc).lower():
                raise

        # an index under construction answers a search with no hits and no error: wait for the engine's own word OPERATIONAL, and say so when it does not come
        def not_ready(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
            r = _vector_row(rows, NB_LABEL, "embedding")
            return [] if r is not None and str(r.get("status", "")).upper() == "OPERATIONAL" else [{"label": NB_LABEL, "status": _status_text(r)}]

        _, pending, waited = wait_until_operational(fn, not_ready, INDEX_WAIT_S if wait_s is None else wait_s, sleep=sleep, clock=clock)
        if pending:
            raise RuntimeError(f"index not operational after {waited['waited_s']} s (limit {waited['limit_s']} s, {waited['reads']} reads): {pending}")

    try:
        neighbours_q = reader_neighbors_statement(NB_LABEL)   # raises when the page border it narrows is gone: never a silent second replace
    except RuntimeError as exc:
        def lost() -> List[Dict[str, Any]]:
            raise exc
        return [_check("neighbours_cut_at_k_before_the_filters", "", lost, lambda rows: False),
                _check("vector_search_cut_at_k_before_the_filters", "", lost, lambda rows: False)]
    vs_q, vs_fetch = graph_repo.vector_search_statement(NB_LABEL, "embedding", True, True, "record_id")

    def neighbours() -> List[Dict[str, Any]]:
        seed()
        rows = fn.query(neighbours_q, {"pid": "x", "rid": "N", "fetch": 40, "k": NB_K, "thr": 0.95})
        return [{"b": [r["b"] for r in rows], "scores": [round(float(r["score"]), 4) for r in rows]}]

    def search() -> List[Dict[str, Any]]:
        seed()
        rows = fn.query(vs_q, {"k": NB_K, "fetch": vs_fetch(NB_K), "vec": _nb_vec(0.0), "pid": "x"})
        return [{"rid": [r["rid"] for r in rows], "dist": [round(float(r["dist"]), 6) for r in rows]}]

    return [
        _check("neighbours_cut_at_k_before_the_filters", neighbours_q, neighbours,
               lambda rows: len(rows) == 1 and rows[0]["b"] == ["A", "B"] and rows[0]["scores"] == sorted(rows[0]["scores"], reverse=True)),
        _check("vector_search_cut_at_k_before_the_filters", vs_q, search,
               lambda rows: len(rows) == 1 and rows[0]["rid"] == ["N", "A", "B"] and rows[0]["dist"] == sorted(rows[0]["dist"])),
    ]



# ------------------------------------------------------------------------------------------------
# ENC-TSK-T87-0S: the LARGEST real answer of the reader's chunked node read, so the reply-size limits are not seen for the first time at the
# second reader switch. INFORMATIVE and read only; it never changes "passed". Three nodes (the size limit depends on bytes, not on degree
# alone): the best connected, the one with the most bytes in its own properties (the vector left out), one at the median degree. For each, the
# reader's own traversal walk (graph_query_api _query_traversal, direction "both", its default depth and MAX_DEPTH, the node's most common edge
# type) is run as the reader runs it: the walk returns engine ids (falkordb_forms.traversal_ids_cypher, limit = the engine's cap - 1), the nodes
# are read in chunks of the reader's _NODE_FETCH_CHUNK with NODES_BY_ENGINE_IDS_CYPHER, the answer is built until the reader's NODE_ANSWER_MAX_BYTES
# or NODE_READ_MAX_SECONDS. Only record ids, counts, bytes, milliseconds and the truncation reason are reported: no node text, no vector.
# The reader's constants live in lambda_function.py (not importable without its side effects): test_largest_answer_read_t87_0s.py (graph_query_api)
# compares each value here with the reader's, and the traversal text with the one the reader builds.
# ------------------------------------------------------------------------------------------------
LARGEST_NODE_FETCH_CHUNK = 200          # lambda_function._NODE_FETCH_CHUNK
LARGEST_ANSWER_MAX_BYTES = 4_500_000    # lambda_function.NODE_ANSWER_MAX_BYTES
LARGEST_READ_MAX_SECONDS = 8.0          # lambda_function.NODE_READ_MAX_SECONDS
LARGEST_DEPTHS = (2, 5)                 # the reader's default depth (params.get("depth", 2)) and its MAX_DEPTH
LARGEST_TOTAL_SECONDS = 600.0           # the whole check: later reads are skipped (and said) after this; lowered from 900 (ENC-TSK-T87-0V)
LARGEST_PAUSE_SECONDS = 3.0             # between two walks: the graph is LIVE, a waiting write must get through (the dual-write sink gives up after about 2 s)
LARGEST_MIN_FREE_SHARE = 0.30           # before a depth-5 walk: below this free share of the function's memory the walk is skipped, with the numbers
# What the reader answers when the engine ends a statement after its 10 s (TIMEOUT_DEFAULT): the function replies with the engine's "Query timed out",
# graph_repo raises GraphQueryTimeLimit (ENC-TSK-T87-0T) and _handle_search answers 422 QUERY_TIME_LIMIT_REACHED, retryable false.
LARGEST_READER_ON_ENGINE_TIMEOUT = {"status": 422, "code": "QUERY_TIME_LIMIT_REACHED", "retryable": False}
LARGEST_DEGREE_READ = ("MATCH (n)-[r]-() WHERE n.project_id = $pid RETURN id(n) AS nid, n.record_id AS rid, count(r) AS deg")
LARGEST_NODE_PAGE = "MATCH (n) WHERE n.project_id = $pid AND id(n) >= $after RETURN id(n) AS nid, n ORDER BY nid LIMIT $page"
LARGEST_EDGE_TYPES = "MATCH (n)-[r]-() WHERE id(n) = $nid RETURN type(r) AS t, count(r) AS c ORDER BY c DESC"


def largest_traversal_statement(edge_type: str, depth: int) -> str:
    """The Neo4j-path text of graph_query_api _query_traversal for direction "both" (no weight filter)."""
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", edge_type):      # the reader writes the type bare, from its allowed list
        raise ValueError("edge type is not a plain name")
    return (f"MATCH path = (start)-[:{edge_type}*1..{int(depth)}]-(related) "
            "WHERE start.record_id = $record_id AND start.project_id = $project_id "
            "UNWIND nodes(path) AS n RETURN DISTINCT n")


def _is_engine_timeout(exc: BaseException) -> bool:
    """The engine ended a statement at its own time limit (FalkorDB: 'Query timed out'; the function passes the text on). A timeout of the call
    or of the network is not one: it stays an error."""
    return "query timed out" in error_head(exc).lower()   # the engine's own text, as graph_repo.engine_time_limit reads it; never the errCtx


def _node_answer_bytes(cell: Any) -> int:
    """The JSON size of the node as the reader's _node_to_dict builds it: its properties without the embedding, plus _labels."""
    import json as _json

    props = {k: v for k, v in _node_props(cell).items() if k != "embedding"}
    props["_labels"] = sorted(cell.get("labels") or []) if isinstance(cell, dict) else []
    return len(_json.dumps(props, default=str))


# ------------------------------------------------------------------------------------------------
# ENC-TSK-T87-1W: the weighted walk of the graph signal, the present statement beside the fixed-length form, on gamma's FalkorDB (read only, informative)
# ------------------------------------------------------------------------------------------------
WALK_CHECK_BEST_CONNECTED = 8            # the best connected anchors (most governed-type relationships): the heavy walks
WALK_CHECK_SAMPLE = 12                   # and a fixed sample of the others (first by sha1 of the record id: the same ones on every run)
WALK_CHECK_REPEATS = 3                   # present and new alternate this many times per anchor
WALK_CHECK_TOTAL_SECONDS = 240.0         # later anchors are skipped (and said) after this; the graph is LIVE
WALK_CHECK_PAUSE_SECONDS = 1.0           # between two anchors
WALK_CHECK_ALL_ROWS = 100000             # the present statement's limit for the check: every endpoint, so that the whole result is compared
WALK_CHECK_REL_TOL = 1e-9
WALK_CHECK_ABS_TOL = 1e-12


def walk_degree_statement(forms: Any) -> str:
    """The degree of every record in the project, over the governed edge types, as _anchor_degree counts it (one row per relationship, per record id)."""
    return (f"MATCH (a)-[r:{'|'.join(forms.WALK_EDGE_WEIGHTS)}]-() WHERE a.project_id = $pid AND a.record_id IS NOT NULL "
            "RETURN a.record_id AS rid, count(r) AS deg")


def walk_check_anchors(degrees: Dict[str, int], best: int = WALK_CHECK_BEST_CONNECTED, sample: int = WALK_CHECK_SAMPLE) -> List[Dict[str, Any]]:
    """The best connected first, then a fixed sample of the rest ordered by sha1 of the record id."""
    ranked = sorted(degrees.items(), key=lambda kv: (-kv[1], kv[0]))
    top = [{"rid": rid, "degree": deg, "why": "best_connected"} for rid, deg in ranked[:best]]
    rest = sorted(ranked[best:], key=lambda kv: hashlib.sha1(kv[0].encode()).hexdigest())[:sample]
    return top + [{"rid": rid, "degree": deg, "why": "sample"} for rid, deg in rest]


def walk_compare_scores(present: Dict[str, float], fixed: Dict[str, float], top_n: int = 25) -> Dict[str, Any]:
    """Equal when both name the same record ids and every score agrees within 1e-9 (relative) or 1e-12 (absolute); the top list is compared by its
    scores, so tied scores in another order do not count as a difference."""
    only_present = sorted(set(present) - set(fixed))
    only_fixed = sorted(set(fixed) - set(present))
    worst, worst_rid = 0.0, None
    differing: List[str] = []
    for rid in sorted(set(present) & set(fixed)):
        a, b = present[rid], fixed[rid]
        err = abs(a - b)
        if err > WALK_CHECK_ABS_TOL and err > WALK_CHECK_REL_TOL * max(abs(a), abs(b)):
            differing.append(rid)
        rel = err / max(abs(a), abs(b), 1e-300)
        if rel > worst:
            worst, worst_rid = rel, rid
    top_p = sorted(present.values(), reverse=True)[:top_n]
    top_f = sorted(fixed.values(), reverse=True)[:top_n]
    top_equal = len(top_p) == len(top_f) and all(abs(a - b) <= max(WALK_CHECK_ABS_TOL, WALK_CHECK_REL_TOL * max(abs(a), abs(b))) for a, b in zip(top_p, top_f))
    return {"equal": not (only_present or only_fixed or differing), "n_present": len(present), "n_fixed": len(fixed),
            "only_in_present": only_present[:20], "only_in_fixed": only_fixed[:20], "differing": differing[:20],
            "worst_relative_difference": worst, "worst_record_id": worst_rid, "top_scores_equal": top_equal}


def walk_fixed_evidence(fn: Any, project_id: str = "enceladus", clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                        timer: Callable[[], float] = time.perf_counter, repeats: int = WALK_CHECK_REPEATS, pause_s: Optional[float] = None) -> Dict[str, Any]:
    """Read only and informative (it never changes "passed"). For the best connected anchors and a fixed sample: the present walk statement and the
    fixed-length form (one statement per hop, summed here) are each sent ``repeats`` times, alternating, and timed from this script (the invoke
    included, the same for both); their scores are compared over EVERY endpoint. The hop bound is the function's (2 above degree 150, else 3). An
    engine time limit on either statement is recorded and ends that anchor's repeats. Nothing is written; the evidence names record ids and numbers,
    never a title or a row."""
    forms = _falkordb_forms()
    pause = WALK_CHECK_PAUSE_SECONDS if pause_s is None else pause_s
    t0 = clock()
    degrees = {str(r["rid"]): int(r["deg"]) for r in fn.query(walk_degree_statement(forms), {"pid": project_id}) if r.get("rid")}
    anchors = walk_check_anchors(degrees)
    out: Dict[str, Any] = {"informative": True, "read_only": True, "project_id": project_id, "records_with_edges": len(degrees), "repeats": repeats,
                           "anchors": [], "settings": {"best_connected": WALK_CHECK_BEST_CONNECTED, "sample": WALK_CHECK_SAMPLE,
                                                       "total_seconds": WALK_CHECK_TOTAL_SECONDS, "pause_s": pause,
                                                       "relative_tolerance": WALK_CHECK_REL_TOL, "limit_for_the_present_statement": WALK_CHECK_ALL_ROWS}}

    def run_present(rid: str, hops: int) -> Tuple[Dict[str, float], float]:
        t = timer()
        rows = fn.query(forms.walk_present_cypher(hops), {"rid": rid, "project_id": project_id, "limit": WALK_CHECK_ALL_ROWS})
        ms = (timer() - t) * 1000.0
        return {str(r["rid"]): float(r["score"]) for r in rows if r.get("rid")}, ms

    def run_fixed(rid: str, hops: int) -> Tuple[Dict[str, float], float]:
        t = timer()
        sums: Dict[str, float] = {}
        for length in range(1, hops + 1):
            for r in fn.query(forms.walk_fixed_cypher(length), {"rid": rid, "project_id": project_id}):
                if r.get("rid"):
                    sums[str(r["rid"])] = sums.get(str(r["rid"]), 0.0) + float(r.get("score") or 0.0)
        return sums, (timer() - t) * 1000.0

    for a in anchors:
        row: Dict[str, Any] = {"record_id": a["rid"], "degree": a["degree"], "why": a["why"],
                               "hops": forms.WALK_HUB_HOPS if a["degree"] > forms.WALK_HUB_DEGREE else forms.WALK_MAX_HOPS}
        out["anchors"].append(row)
        if clock() - t0 > WALK_CHECK_TOTAL_SECONDS:
            row["skipped"] = f"the check passed {WALK_CHECK_TOTAL_SECONDS} s"
            continue
        try:  # the present statement builds every path as an object: with less than 30 percent of the engine's memory free the anchor is skipped
            mem = fn.memory()
            free = (1.0 - (mem["used_memory_rss"] / mem["total_system_memory"])
                    if mem.get("total_system_memory") and mem.get("used_memory_rss") else None)
        except Exception as exc:  # noqa: BLE001 - without the number the anchor is not started
            row["skipped"] = f"memory not read: {type(exc).__name__}: {str(exc)[:150]}"
            continue
        if free is None or free < LARGEST_MIN_FREE_SHARE:
            row["skipped"] = "memory not measured" if free is None else f"free memory {round(free, 4)} below {LARGEST_MIN_FREE_SHARE}"
            continue
        present_ms: List[float] = []
        fixed_ms: List[float] = []
        present: Dict[str, float] = {}
        fixed: Dict[str, float] = {}
        try:
            for _ in range(repeats):
                present, ms = run_present(a["rid"], row["hops"])
                present_ms.append(round(ms, 1))
                fixed, ms = run_fixed(a["rid"], row["hops"])
                fixed_ms.append(round(ms, 1))
        except Exception as exc:  # noqa: BLE001
            row["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
            row["engine_time_limit"] = _is_engine_timeout(exc)
            row["completed_repeats"] = [len(present_ms), len(fixed_ms)]
        if present_ms:
            row["present_ms"] = {"each": present_ms, "min": min(present_ms), "median": sorted(present_ms)[len(present_ms) // 2]}
        if fixed_ms:
            row["fixed_ms"] = {"each": fixed_ms, "min": min(fixed_ms), "median": sorted(fixed_ms)[len(fixed_ms) // 2]}
        if present_ms and fixed_ms and len(present_ms) == len(fixed_ms):
            row["comparison"] = walk_compare_scores(present, fixed)
        sleep(pause)
    done = [r for r in out["anchors"] if "comparison" in r]
    pm = sorted(r["present_ms"]["median"] for r in done)
    fm = sorted(r["fixed_ms"]["median"] for r in done)
    hub = [r for r in done if r["degree"] > forms.WALK_HUB_DEGREE]
    out["summary"] = {"anchors_listed": len(out["anchors"]), "anchors_compared": len(done), "anchors_equal": sum(1 for r in done if r["comparison"]["equal"]),
                      "anchors_differing": [r["record_id"] for r in done if not r["comparison"]["equal"]],
                      "anchors_with_error": [r["record_id"] for r in out["anchors"] if r.get("error")],
                      "anchors_skipped": [r["record_id"] for r in out["anchors"] if r.get("skipped")],
                      "present_median_ms_total": round(sum(pm), 1), "fixed_median_ms_total": round(sum(fm), 1),
                      "fixed_over_present": round(sum(fm) / sum(pm), 3) if pm and sum(pm) > 0 else None,
                      "hub_anchors_compared": len(hub), "all_equal": bool(done) and all(r["comparison"]["equal"] for r in done),
                      "worst_relative_difference": max((r["comparison"]["worst_relative_difference"] for r in done), default=None)}
    return out


def largest_answer_pick(fn: Any, project_id: str, page: int = LARGEST_NODE_FETCH_CHUNK) -> Dict[str, Any]:
    """Pick the three nodes: the best connected, the one with the most property bytes (vector left out) and the one at the median degree.
    Degrees come from one statement (at most one row per node); the bytes from pages of nodes read as the reader reads a chunk."""
    degrees = {int(r["nid"]): (str(r["rid"]), int(r["deg"])) for r in fn.query(LARGEST_DEGREE_READ, {"pid": project_id}) if r.get("rid")}
    ranked = sorted(degrees.items(), key=lambda kv: (-kv[1][1], kv[0]))
    best_bytes: Optional[Tuple[int, int, str]] = None
    after, pages = 0, 0
    while True:
        rows = fn.query(LARGEST_NODE_PAGE, {"pid": project_id, "after": after, "page": page})
        pages += 1
        for r in rows:
            b = _node_answer_bytes(r["n"])
            rid = str(_node_props(r["n"]).get("record_id") or r["nid"])
            if best_bytes is None or b > best_bytes[0]:
                best_bytes = (b, int(r["nid"]), rid)
        if len(rows) < page:
            break
        after = int(rows[-1]["nid"]) + 1
    picks: List[Dict[str, Any]] = []
    if ranked:
        nid, (rid, deg) = ranked[0]
        picks.append({"why": "best_connected", "nid": nid, "rid": rid, "degree": deg})
    if best_bytes:
        nid = best_bytes[1]
        picks.append({"why": "most_property_bytes", "nid": nid, "rid": best_bytes[2], "degree": degrees.get(nid, ("", 0))[1], "node_bytes": best_bytes[0]})
    if ranked:
        nid, (rid, deg) = ranked[len(ranked) // 2]
        picks.append({"why": "median_degree", "nid": nid, "rid": rid, "degree": deg})
    return {"nodes_with_edges": len(ranked), "node_pages_read": pages, "picks": picks}


def largest_answer_read(fn: Any, project_id: str, nid: int, rid: str, forms: Any, depth: int, edge_type: str, limit: int,
                        clock: Callable[[], float] = time.monotonic) -> Dict[str, Any]:
    """One traversal answer built as the reader builds it (ids first, the nodes in chunks, stop at the size or the time budget)."""
    import json as _json

    t0 = clock()
    out: Dict[str, Any] = {"record_id": rid, "depth": depth, "edge_type": edge_type}
    stmt = forms.traversal_ids_cypher(largest_traversal_statement(edge_type, depth), limited=True)
    try:
        ids = list(dict.fromkeys(r["nid"] for r in fn.query(stmt, {"record_id": rid, "project_id": project_id, "limit": limit})))
    except Exception as exc:  # noqa: BLE001
        if not _is_engine_timeout(exc):
            raise
        out.update(truncated_by="engine_timeout", walk_ms=round((clock() - t0) * 1000.0, 1), total_ms=round((clock() - t0) * 1000.0, 1),
                   error=f"{type(exc).__name__}: {str(exc)[:200]}", reader_answer=dict(LARGEST_READER_ON_ENGINE_TIMEOUT))
        return out
    walk_ms = round((clock() - t0) * 1000.0, 1)
    out.update(ids=len(ids), walk_ms=walk_ms, limit=limit, limit_reached=len(ids) >= limit)
    deadline = clock() + LARGEST_READ_MAX_SECONDS
    used, nodes, chunks, truncated, max_reply = 0, 0, 0, None, 0
    pos = 0
    t1 = clock()
    while pos < len(ids) and truncated is None:
        if chunks and clock() >= deadline:
            truncated = "time"
            break
        chunk = ids[pos:pos + LARGEST_NODE_FETCH_CHUNK]
        pos += len(chunk)
        chunks += 1
        try:
            rows = fn.query(forms.NODES_BY_ENGINE_IDS_CYPHER, {"ids": chunk})
        except Exception as exc:  # noqa: BLE001
            if not _is_engine_timeout(exc):
                raise
            truncated = "engine_timeout"
            out["reader_answer"] = dict(LARGEST_READER_ON_ENGINE_TIMEOUT)
            out["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
            break
        max_reply = max(max_reply, len(_json.dumps(rows, default=str)))      # the function reply, the vector included
        for r in rows:
            b = _node_answer_bytes(r["n"])
            if used + b > LARGEST_ANSWER_MAX_BYTES:
                truncated = "size"
                break
            used += b
            nodes += 1
    out.update(chunks=chunks, nodes_read=nodes, answer_bytes=used, largest_reply_bytes=max_reply, read_ms=round((clock() - t1) * 1000.0, 1),
               total_ms=round((clock() - t0) * 1000.0, 1), truncated_by=truncated or ("limit" if out["limit_reached"] else "none"))
    return out


def largest_answer_evidence(fn: Any, project_id: str = "enceladus", clock: Callable[[], float] = time.monotonic,
                            sleep: Callable[[float], None] = time.sleep, pause_s: Optional[float] = None,
                            now: Optional[Callable[[], Any]] = None) -> Dict[str, Any]:
    """The three nodes at the reader's default depth first, then at its maximum depth, the median node first and the best connected last (the walks run
    on the LIVE graph: a long read holds it and a write may have to wait). A pause between two walks; before each depth-5 walk the function's memory is
    read and below 30 percent free the walk is skipped with the numbers; after the first walk that hits the engine's time limit the remaining depth-5
    walks are skipped and it is said. The evidence carries the start and the end time of the whole check (UTC) so the dual-write failure lines and the
    errors of graph sync can be counted for exactly that window."""
    import datetime as _dt

    graph_repo = _seam_modules()[0]
    forms = _falkordb_forms()
    now = now or (lambda: _dt.datetime.now(_dt.timezone.utc))
    pause = LARGEST_PAUSE_SECONDS if pause_s is None else pause_s
    started = now()
    t0 = clock()
    limit = int(graph_repo.DEFAULT_RESULT_CAP) - 1                       # the reader's limit one row below the engine's cap
    picked = largest_answer_pick(fn, project_id)
    order = {"median_degree": 0, "most_property_bytes": 1, "best_connected": 2}
    picks = sorted(picked["picks"], key=lambda p: order.get(p["why"], 1))
    out: Dict[str, Any] = {"project_id": project_id, "chunk": LARGEST_NODE_FETCH_CHUNK, "max_bytes": LARGEST_ANSWER_MAX_BYTES,
                           "max_read_seconds": LARGEST_READ_MAX_SECONDS, "nodes_with_edges": picked["nodes_with_edges"],
                           "node_pages_read": picked["node_pages_read"], "pause_s": pause, "min_free_memory_share": LARGEST_MIN_FREE_SHARE,
                           "reader_answer_on_engine_timeout": dict(LARGEST_READER_ON_ENGINE_TIMEOUT),
                           "started_at": started.strftime("%Y-%m-%dT%H:%M:%SZ"), "reads": []}
    edge_of: Dict[int, str] = {}
    timed_out_at_depth5 = False
    walked = 0
    for depth in LARGEST_DEPTHS:
        for pick in picks:
            row: Dict[str, Any] = {"why": pick["why"], "degree": pick["degree"], "record_id": pick["rid"], "depth": depth}
            if pick.get("node_bytes") is not None:
                row["node_bytes"] = pick["node_bytes"]
            out["reads"].append(row)
            if clock() - t0 > LARGEST_TOTAL_SECONDS:
                row["skipped"] = f"the check passed {LARGEST_TOTAL_SECONDS} s"
                continue
            if depth == max(LARGEST_DEPTHS):
                if timed_out_at_depth5:
                    row["skipped"] = "an earlier depth-5 walk hit the engine's time limit"
                    continue
                try:
                    mem = fn.memory()
                    # GraphFunction.memory turns a number the engine did not give into 0: 0 is "not measured", never "100 percent free"
                    free = (1.0 - (mem["used_memory_rss"] / mem["total_system_memory"])
                            if mem.get("total_system_memory") and mem.get("used_memory_rss") else None)
                except Exception as exc:  # noqa: BLE001 - without the number the walk is not started
                    row["skipped"] = f"memory not read: {type(exc).__name__}: {str(exc)[:150]}"
                    continue
                row["memory"] = {k: mem.get(k) for k in ("used_memory_rss", "total_system_memory")}
                if free is None:
                    row["skipped"] = "memory not measured (used_memory_rss or total_system_memory reads 0)"
                    continue
                if free < LARGEST_MIN_FREE_SHARE:
                    row["skipped"] = f"free memory {round(free, 4)} below {LARGEST_MIN_FREE_SHARE}"
                    continue
            if walked and pause > 0:
                sleep(pause)
            walked += 1
            try:
                if pick["nid"] not in edge_of:
                    types = [str(r["t"]) for r in fn.query(LARGEST_EDGE_TYPES, {"nid": pick["nid"]})]
                    edge_of[pick["nid"]] = types[0] if types else "CHILD_OF"
                row.update(largest_answer_read(fn, project_id, pick["nid"], pick["rid"], forms, depth, edge_of[pick["nid"]], limit, clock))
            except Exception as exc:  # noqa: BLE001 - recorded, never decides passed
                row["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
            if depth == max(LARGEST_DEPTHS) and row.get("truncated_by") == "engine_timeout":
                timed_out_at_depth5 = True
    out["depth5_stopped_after_engine_timeout"] = timed_out_at_depth5
    out["total_ms"] = round((clock() - t0) * 1000.0, 1)
    out["ended_at"] = now().strftime("%Y-%m-%dT%H:%M:%SZ")
    return out


# ------------------------------------------------------------------------------------------------
# ENC-TSK-T87-0U (ENC-ISS-A36): the exact PAIR SET of the dedup signal for EVERY node and every label it uses, against the pair set the reader's own
# vector_neighbors returns, and against the same exact set from the Neo4j export's vectors. INFORMATIVE and read only. The exact side is computed on
# the runner from vectors already read (no load on the graph; pure Python, no dependency); the reader side is ONE pass of vector_neighbors per label, the
# load of one hourly health run. Only record ids, counts and scores are reported: never a vector.
# A pair differing between the two sets is split into: a TIE (its exact score is within 1e-6 of the k-th score of the cut list it sits in: which of equal
# scores falls inside the cut is arbitrary: the place after the k-th has the k-th's score), an EDGE score (within 1e-6 of the threshold), or BEYOND both (a real index miss or extra). Order of the tests:
# tie, edge, beyond.
# ------------------------------------------------------------------------------------------------
PAIR_TIE = 1e-6
PAIR_EXAMPLES = 20
PAIR_BUDGET_SECONDS = 1000.0            # the whole check; the ops job limit is 45 minutes (graph-plane-deploy.yml line 603); lowered from 1500 (ENC-TSK-T87-0V)


def _dedup_module() -> Any:
    """graph_query_api/dedup_convergence.py loaded by path (it imports graph_repo, which _seam_modules puts on the path): the labels, k, threshold and
    normalize_pair of the dedup signal are the ones it uses, not copies."""
    import importlib.util
    import os as _os

    _seam_modules()
    here = _os.path.dirname(_os.path.abspath(__file__))
    path = _os.path.normpath(_os.path.join(here, "..", "..", "backend", "lambda", "graph_query_api", "dedup_convergence.py"))
    spec = importlib.util.spec_from_file_location("dedup_convergence_for_pairs", path)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def exact_pair_set(nodes: List[Tuple[Any, str, Any, Any, List[float]]], project_id: str, k: int, threshold: float, normalize: Callable[[str, str], Tuple[str, str]],
                   tie: float = PAIR_TIE) -> Dict[str, Any]:
    """The exact pair set of one label from its unit vectors: for each live node the nearest k over ALL nodes of the label (itself, other projects and
    superseded nodes included, equal scores by id), cut at k, THEN the project, superseded, self and threshold filters (reference_cut_first's rule). Returns
    {pairs: {key: {score, boundary}}, kth: {rid: the k-th score when equal scores straddle the cut, else None}, live: {rid: unit}}."""
    import heapq
    from operator import mul

    ids = [n[0] for n in nodes]
    vecs = [n[4] for n in nodes]
    pairs: Dict[Tuple[str, str], Dict[str, Any]] = {}
    kth: Dict[str, Optional[float]] = {}
    live: Dict[str, List[float]] = {}
    for qi, (eid, rid, pid, sup, qu) in enumerate(nodes):
        if pid != project_id or sup is not None:
            continue
        live.setdefault(normalize(rid, rid)[0], qu)
        scores = [(1.0 + sum(map(mul, qu, v))) / 2.0 for v in vecs]
        top = heapq.nsmallest(k + 1, range(len(nodes)), key=lambda i: (-scores[i], ids[i]))
        kscore = scores[top[k - 1]] if len(top) >= k else None
        # equal scores STRADDLE the cut when the place after the k-th has the k-th's score: which of them is inside is arbitrary
        straddle = kscore is not None and len(top) > k and abs(scores[top[k]] - kscore) <= tie
        kth[normalize(rid, rid)[0]] = kscore if straddle else None
        for i in top[:k]:
            _, brid, bpid, bsup, _u = nodes[i]
            if bpid != project_id or bsup is not None or brid == rid or scores[i] < threshold:
                continue
            key = normalize(rid, brid)
            boundary = straddle and abs(scores[i] - kscore) <= tie
            old = pairs.get(key)
            if old is None:
                pairs[key] = {"score": scores[i], "boundary": boundary}
            else:
                old["boundary"] = old["boundary"] and boundary      # tie-explained only when EVERY list that holds the pair has it on a straddled cut
    return {"pairs": pairs, "kth": kth, "live": live}


def largest_component(pairs: Any) -> set:
    """The record ids of the largest connected component of the graph whose edges are the pairs (union-find). Ties by the smallest record id."""
    parent: Dict[str, str] = {}

    def find(x: str) -> str:
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for a, b in pairs:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb
    groups: Dict[str, set] = collections.defaultdict(set)
    for x in list(parent):
        groups[find(x)].add(x)
    if not groups:
        return set()
    return sorted(groups.values(), key=lambda g: (-len(g), min(g)))[0]


def classify_pair_difference(exact: Dict[str, Any], reader: Dict[Tuple[str, str], float], threshold: float, tie: float = PAIR_TIE,
                             examples: int = PAIR_EXAMPLES) -> Dict[str, Any]:
    """Missing (exact, not in the reader's set) and extra (reader's, not exact) pairs, each split into tie, edge (score within ``tie`` of the threshold)
    and beyond; up to ``examples`` record id pairs of the beyond kind; records with a twin on one side and none on the other."""
    from operator import mul

    ep, kth, live = exact["pairs"], exact["kth"], exact["live"]
    missing = sorted(set(ep) - set(reader))
    extra = sorted(set(reader) - set(ep))

    def exact_score(key: Tuple[str, str]) -> Optional[float]:
        a, b = live.get(key[0]), live.get(key[1])
        return None if a is None or b is None else (1.0 + sum(map(mul, a, b))) / 2.0

    def kind(key: Tuple[str, str], score: Optional[float], boundary: bool) -> str:
        if boundary:
            return "tie"
        if score is not None and abs(score - threshold) <= tie:
            return "edge"
        return "beyond"

    out: Dict[str, Any] = {"exact_pairs": len(ep), "reader_pairs": len(reader), "common": len(set(ep) & set(reader))}
    for name, keys in (("missing", missing), ("extra", extra)):
        counts = {"tie": 0, "edge": 0, "beyond": 0}
        ex: List[Dict[str, Any]] = []
        for key in keys:
            sc = ep[key]["score"] if name == "missing" else exact_score(key)
            if name == "missing":
                boundary = ep[key]["boundary"]
            else:
                boundary = any(kth.get(r) is not None and sc is not None and abs(sc - kth[r]) <= tie for r in key)
            kd = kind(key, sc, boundary)
            counts[kd] += 1
            if kd == "beyond" and len(ex) < examples:
                ex.append({"pair": list(key), "exact_score": None if sc is None else round(sc, 6), "reader_score": None if name == "missing" else round(reader[key], 6)})
        out[name] = len(keys)
        out[name + "_ties"], out[name + "_edge"], out[name + "_beyond"] = counts["tie"], counts["edge"], counts["beyond"]
        out[name + "_beyond_examples"] = ex
    exact_nodes = {r for key in ep for r in key}
    reader_nodes = {r for key in reader for r in key}
    only_exact = sorted(exact_nodes - reader_nodes)
    only_reader = sorted(reader_nodes - exact_nodes)
    out["records_with_twin_exact_only"], out["records_with_twin_exact_only_examples"] = len(only_exact), only_exact[:examples]
    out["records_with_twin_reader_only"], out["records_with_twin_reader_only_examples"] = len(only_reader), only_reader[:examples]
    return out


class _PlaneLambdaClient:
    """boto3's lambda client shape over the plane's GraphFunction, so graph_repo.FunctionEngine (what the reader uses) runs through the plane's own invoke."""

    def __init__(self, fn: Any) -> None:
        self._fn = fn

    def invoke(self, FunctionName: str = "", InvocationType: str = "", Payload: Any = b"", **_kw: Any) -> Dict[str, Any]:
        import io as _io

        body = self._fn._invoke(json.loads(Payload))
        return {"Payload": _io.BytesIO(json.dumps(body, default=str).encode())}


def reader_pair_rows(fn: Any, label: str, project_id: str, k: int, threshold: float,
                     engine_factory: Optional[Callable[[Any], Any]] = None) -> List[Any]:
    """The reader's own vector_neighbors (graph_repo's function-engine override: NEIGHBORS_PAGE_QUERY, cut at k first, paged) for one label, run over the plane's
    invoke: the load of one hourly health run for this label. Rows a, b, score."""
    graph_repo = _seam_modules()[0]
    engine = engine_factory(fn) if engine_factory else graph_repo.FunctionEngine(fn.name, fn.graph, client=_PlaneLambdaClient(fn))

    class _Kit:
        engine_name = "falkordb"
        key_prop = "record_id"

        def __init__(self, eng: Any) -> None:
            self.engine = eng

        def flush(self) -> None:
            return None

        def require_vector_engine(self) -> Any:
            return self.engine.module_version()

        def _require_vector_index(self, label: str, prop: str) -> None:
            return None

    repo = graph_repo._with_function_overrides(_Kit(engine))
    return list(repo.vector_neighbors(label, "embedding", int(k), float(threshold), project_id=project_id))


def export_label_nodes(s3: Any, bucket: str, prefix: str, labels: List[str], run_ts: str = "") -> Dict[str, List[Tuple[int, str, Any, Any, List[float]]]]:
    """label -> ALL nodes of the Neo4j export with an embedding (all projects, superseded included) as (position, record id, project, superseded_by,
    unit vector); the position stands in for an engine id (the export has none). Read only; the export is already read by the plane."""
    _, nodes_raw, _ = read_export(s3, bucket, prefix, "gamma", run_ts)
    out: Dict[str, List[Tuple[int, str, Any, Any, List[float]]]] = {lab: [] for lab in labels}
    for pos, row in enumerate(_read_ndjson_gz(nodes_raw)):
        _, node_labels, props = _node_fields(row)
        if not props.get("record_id") or not _is_vector(props.get("embedding")):
            continue
        u = _unit_vector(props["embedding"])
        for lab in labels:
            if lab in (node_labels or []) and u is not None:
                out[lab].append((pos, str(props["record_id"]), props.get("project_id"), props.get("superseded_by"), u))
    return out


def pair_set_evidence(fn: Any, project_id: str = "enceladus", fn_nodes: Optional[Dict[str, Tuple[List[Any], Dict[str, List[float]], int]]] = None,
                      export_nodes: Optional[Dict[str, List[Any]]] = None, clock: Callable[[], float] = time.monotonic,
                      budget_s: float = PAIR_BUDGET_SECONDS, engine_factory: Optional[Callable[[Any], Any]] = None,
                      reader_rows: Optional[Callable[[str], List[Any]]] = None, dedup: Any = None,
                      now: Optional[Callable[[], Any]] = None, components_out: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Per label of the dedup signal: the exact pairs from the function's vectors, the reader's pairs (vector_neighbors once), their difference split into
    tie / edge / beyond, and the exact pairs from the export's vectors. Totals over the union of the labels (what DuplicatePairStock counts)."""
    import datetime as _dt

    dd = dedup or _dedup_module()
    k, thr, normalize = int(dd.DEFAULT_VECTOR_TOP_K), float(dd.DEFAULT_COSINE_THRESHOLD), dd.normalize_pair
    labels = list(dd.DEFAULT_LABEL_VECTOR_INDEXES)
    now = now or (lambda: _dt.datetime.now(_dt.timezone.utc))
    t0 = clock()
    out: Dict[str, Any] = {"project_id": project_id, "k": k, "threshold": thr, "tie": PAIR_TIE, "labels": {}, "started_at": now().strftime("%Y-%m-%dT%H:%M:%SZ"),
                           "budget_s": budget_s, "tie_rule": "a pair is a tie when its exact score is within 1e-6 of the k-th score of the cut list it sits in; edge: within "
                                                              "1e-6 of the threshold; tested in this order, the rest is beyond"}
    exact_union: Dict[Tuple[str, str], float] = {}
    reader_union: Dict[Tuple[str, str], float] = {}
    export_union: Dict[Tuple[str, str], float] = {}
    union_ex: Dict[str, Any] = {"pairs": {}, "kth": {}, "live": {}}      # the exact sets of all labels as ONE set, for the union's own tie/edge/beyond split
    for label in labels:
        row: Dict[str, Any] = {}
        out["labels"][label] = row
        if clock() - t0 > budget_s:
            row["skipped"] = f"the check passed {budget_s} s"
            continue
        try:
            nodes = (fn_nodes or {}).get(label) or read_label_nodes(fn, label, project_id)
            allnodes = nodes[0]
            row["nodes_all_projects"], row["nodes_live"] = len(allnodes), len(nodes[1])
            row["empty_superseded_by_function"] = sum(1 for n in allnodes if n[3] == "")      # not live: the statements say superseded_by IS NULL
            t1 = clock()
            ex = exact_pair_set(allnodes, project_id, k, thr, normalize)
            row["exact_ms"] = round((clock() - t1) * 1000.0, 1)
            comp = largest_component(ex["pairs"])          # the connected set of the exact pair graph with the most records (for the vector-reference check)
            row["largest_component_size"] = len(comp)
            if components_out is not None:
                components_out[label] = comp
            t2 = clock()
            rows = reader_rows(label) if reader_rows else reader_pair_rows(fn, label, project_id, k, thr, engine_factory)
            row["reader_ms"] = round((clock() - t2) * 1000.0, 1)
            reader: Dict[Tuple[str, str], float] = {}
            for r in rows:
                get = r.get if hasattr(r, "get") else r.__getitem__
                a, b = get("a"), get("b")
                if a and b:
                    key = normalize(a, b)
                    sc = float(get("score") or 0.0)
                    if key not in reader or sc > reader[key]:
                        reader[key] = sc
            row.update(classify_pair_difference(ex, reader, thr))
            for key, info in ex["pairs"].items():
                exact_union[key] = max(exact_union.get(key, 0.0), info["score"])
                old = union_ex["pairs"].get(key)
                union_ex["pairs"][key] = dict(info) if old is None else {"score": max(old["score"], info["score"]), "boundary": old["boundary"] and info["boundary"]}
            for rid, kscore in ex["kth"].items():
                union_ex["kth"].setdefault(rid, kscore)
            for rid, unit in ex["live"].items():
                union_ex["live"].setdefault(rid, unit)
            for key, sc in reader.items():
                reader_union[key] = max(reader_union.get(key, 0.0), sc)
            if export_nodes is not None:
                t3 = clock()
                xe = exact_pair_set(export_nodes.get(label) or [], project_id, k, thr, normalize)
                row["export_exact_pairs"] = len(xe["pairs"])
                row["empty_superseded_by_export"] = sum(1 for n in (export_nodes.get(label) or []) if n[3] == "")
                row["export_exact_ms"] = round((clock() - t3) * 1000.0, 1)
                fk, xk = set(ex["pairs"]), set(xe["pairs"])
                row["export_vs_function_exact"] = {"common": len(fk & xk), "only_export": len(xk - fk), "only_function": len(fk - xk),
                                                   "examples_only_export": [list(p) for p in sorted(xk - fk)[:PAIR_EXAMPLES]],
                                                   "examples_only_function": [list(p) for p in sorted(fk - xk)[:PAIR_EXAMPLES]]}
                for key, info in xe["pairs"].items():
                    export_union[key] = max(export_union.get(key, 0.0), info["score"])
        except Exception as exc:  # noqa: BLE001 - recorded, never decides passed
            row["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
    eu, ru = set(exact_union), set(reader_union)
    incomplete = [lab for lab, r in out["labels"].items() if "skipped" in r or "error" in r]
    out["union"] = {"complete": not incomplete, "labels_missing": incomplete, "exact_pairs_function_vectors": len(eu), "reader_pairs": len(ru), "common": len(eu & ru), "missing": len(eu - ru), "extra": len(ru - eu),
                    "examples_missing": [list(p) for p in sorted(eu - ru)[:PAIR_EXAMPLES]], "examples_extra": [list(p) for p in sorted(ru - eu)[:PAIR_EXAMPLES]]}
    # ENC-TSK-T87-0U criterion 2, the union too: the same split of missing and extra into ties, edge scores and beyond, up to 20 pairs of the beyond kind, and the
    # records with a twin on one side only, over all labels read. (The labels skipped or failed are named in labels_missing: the union is of the rest.)
    out["union"].update(classify_pair_difference(union_ex, reader_union, thr))
    out["union"]["exact_pairs"] = len(eu)
    if export_nodes is not None:
        xu = set(export_union)
        out["union"].update(exact_pairs_export_vectors=len(xu), export_exact_vs_function_exact={"common": len(eu & xu), "only_export": len(xu - eu), "only_function": len(eu - xu)})
    out["total_ms"] = round((clock() - t0) * 1000.0, 1)
    out["ended_at"] = now().strftime("%Y-%m-%dT%H:%M:%SZ")
    return out


FLOW_READ = ("MATCH (a:FlowT)-[r]->(b:FlowT) RETURN a.record_id AS s, type(r) AS t, b.record_id AS e, r.flow_weight AS w")


def flow_weight_check(fn: GraphFunction, forms: Any) -> List[Dict[str, Any]]:
    """The FalkorDB forms of the flow-weight writes, with a read-back of every weight (ENC-TSK-T85-0K): the reinforcement by triple
    changes only the touched edge to default + delta*flow - mu*default; the decay changes every eligible edge that was NOT touched
    to default*(1-mu), and leaves the touched edge and an edge of a type outside the eligible set alone."""
    delta, mu, default, flow = 0.5, 0.1, 1.0, 2.0
    decay_q = forms.decay_cypher("RELATED_TO")

    def seed() -> None:
        fn.query("MATCH (n:FlowT) DETACH DELETE n")
        fn.query(FLOW_SEED)
        fn.query(FLOW_EDGES)

    def weights() -> Dict[Tuple[str, str, str], Any]:
        return {(r["s"], r["t"], r["e"]): r["w"] for r in fn.query(FLOW_READ)}

    def close(a: Any, b: float) -> bool:
        return isinstance(a, (int, float)) and abs(float(a) - b) < 1e-9

    def reinforce() -> List[Dict[str, Any]]:
        seed()
        fn.query(forms.REINFORCEMENT_TRIPLES_CYPHER,
                 {"rows": [{"src": "FA", "rtype": "RELATED_TO", "dst": "FB", "flow": flow},
                           {"src": "NOPE", "rtype": "RELATED_TO", "dst": "FB", "flow": flow}],  # an unmatched triple changes nothing
                  "delta": delta, "mu": mu, "default": default})
        return [{"w": {"|".join(k): v for k, v in weights().items()}}]

    want_touched = default + delta * flow - mu * default

    def expect_reinforce(rows: List[Dict[str, Any]]) -> bool:
        w = rows[0]["w"]
        return (close(w.get("FA|RELATED_TO|FB"), want_touched) and w.get("FC|RELATED_TO|FD") is None
                and w.get("FE|OTHER_KIND|FF") is None)

    def decay() -> List[Dict[str, Any]]:
        seed()
        fn.query(forms.REINFORCEMENT_TRIPLES_CYPHER,
                 {"rows": [{"src": "FA", "rtype": "RELATED_TO", "dst": "FB", "flow": flow}], "delta": delta, "mu": mu, "default": default})
        fn.query(decay_q, {"touched": ["FA|RELATED_TO|FB"], "mu": mu, "default": default})
        return [{"w": {"|".join(k): v for k, v in weights().items()}}]

    def expect_decay(rows: List[Dict[str, Any]]) -> bool:
        w = rows[0]["w"]
        return (close(w.get("FA|RELATED_TO|FB"), want_touched)            # touched: NOT decayed
                and close(w.get("FC|RELATED_TO|FD"), default * (1 - mu))  # untouched and eligible: decayed
                and w.get("FE|OTHER_KIND|FF") is None)                    # not an eligible type: untouched

    out = [_check("flow_weight_reinforcement_by_triple_readback", forms.REINFORCEMENT_TRIPLES_CYPHER, reinforce, expect_reinforce),
           _check("flow_weight_decay_untouched_only_readback", decay_q, decay, expect_decay)]
    try:
        fn.query("MATCH (n:FlowT) DETACH DELETE n")
    except Exception:  # noqa: BLE001 - the statement run's own cleanup deletes the whole scratch graph
        pass
    return out


# ENC-TSK-T87-0X: the STAMPED flow-weight texts that are live on gamma (ENC-TSK-T85-1B): reinforcement_stamped_cypher(label), belongs_to_stamped_cypher(label)
# (both also with an empty label) and decay_stamped_cypher(edge_type), taken from falkordb_forms, never copied. On the scratch graph only.
STAMPED_NODES = (
    "CREATE (:Task {record_id: 'SCR-TSK-001'}), (:Task {record_id: 'SCR-TSK-002'}), (:Issue {record_id: 'SCR-ISS-001'}), "
    "(:Misc {record_id: 'ZZZ-OTHER-001'}), (:Project {project_id: 'scr'})")
STAMPED_EDGES = (
    "MATCH (t1:Task {record_id: 'SCR-TSK-001'}), (t2:Task {record_id: 'SCR-TSK-002'}), (i1:Issue {record_id: 'SCR-ISS-001'}), "
    "(u1:Misc {record_id: 'ZZZ-OTHER-001'}), (p:Project {project_id: 'scr'}) "
    "CREATE (t1)-[:RELATES_TO]->(t2), (i1)-[:RELATES_TO]->(t2), (u1)-[:RELATES_TO]->(t2), (t1)-[:BELONGS_TO]->(p), (i1)-[:BELONGS_TO]->(p)")
STAMPED_READ = ("MATCH (a)-[r]->(b) RETURN coalesce(a.record_id, a.project_id) AS s, type(r) AS t, coalesce(b.record_id, b.project_id) AS e, "
                "r.flow_weight AS w, r.flow_cycle AS c")
STAMPED_PARAMS = {"delta": 0.5, "mu": 0.1, "default": 1.0}
STAMPED_FLOW = 2.0
STAMPED_ROWS = (  # (src, rtype, dst, label named by the source id)
    ("SCR-TSK-001", "RELATES_TO", "SCR-TSK-002"), ("SCR-ISS-001", "RELATES_TO", "SCR-TSK-002"), ("ZZZ-OTHER-001", "RELATES_TO", "SCR-TSK-002"),
    ("SCR-TSK-001", "BELONGS_TO", "scr"), ("SCR-ISS-001", "BELONGS_TO", "scr"))


def _stamped_statements(forms: Any, rows: Any = STAMPED_ROWS) -> List[Tuple[str, List[Dict[str, Any]]]]:
    """The statements the reader sends for these rows, grouped as the reinforcement does: by relationship type (BELONGS_TO has its own text) and by the
    label the source id names (forms.record_label; '' = the unlabelled text). Every text comes from falkordb_forms."""
    groups: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for src, rtype, dst in rows:
        label = forms.record_label(src)
        groups.setdefault((rtype == "BELONGS_TO", label), []).append({"src": src, "rtype": rtype, "dst": dst, "flow": STAMPED_FLOW})
    out = []
    for (belongs, label), grp in sorted(groups.items()):
        text = forms.belongs_to_stamped_cypher(label) if belongs else forms.reinforcement_stamped_cypher(label)
        out.append((text, grp))
    return out


def stamped_flow_weight_checks(fn: GraphFunction, forms: Any) -> List[Dict[str, Any]]:
    """Checks of the stamped texts with a read-back and the counters of the engine: the weight after the first run is the formula
    default + delta * flow - mu * default and the edge carries the cycle; the SAME cycle again sets 0 properties; decay stamps an unstamped edge and leaves
    a stamped one alone, and a second decay with the same cycle sets 0 properties."""
    want = STAMPED_PARAMS["default"] + STAMPED_PARAMS["delta"] * STAMPED_FLOW - STAMPED_PARAMS["mu"] * STAMPED_PARAMS["default"]
    decayed = STAMPED_PARAMS["default"] * (1 - STAMPED_PARAMS["mu"])

    def run(cypher: str, params: Dict[str, Any]) -> int:
        body = fn._invoke({"op": "query", "graph": fn.graph, "cypher": cypher, "params": params})
        return int((body.get("counters") or {}).get("properties_set") or 0)

    def seed() -> None:
        fn.query("MATCH (n) DETACH DELETE n")
        fn.query(STAMPED_NODES)
        fn.query(STAMPED_EDGES)

    def state() -> Dict[str, Any]:
        return {f"{r['s']}|{r['t']}|{r['e']}": {"w": r["w"], "c": r["c"]} for r in fn.query(STAMPED_READ)}

    def close(a: Any, b: float) -> bool:
        return isinstance(a, (int, float)) and abs(float(a) - b) < 1e-9

    def reinforce(which: str) -> List[Dict[str, Any]]:
        seed()
        stmts = [(t, g) for t, g in _stamped_statements(forms) if (("BELONGS_TO" in t) == (which == "belongs"))]
        first = [run(t, dict(STAMPED_PARAMS, rows=g, cycle="C1")) for t, g in stmts]
        after_first = state()
        second = [run(t, dict(STAMPED_PARAMS, rows=g, cycle="C1")) for t, g in stmts]
        third = [run(t, dict(STAMPED_PARAMS, rows=g, cycle="C2")) for t, g in stmts]
        return [{"statements": len(stmts), "first_properties_set": first, "second_same_cycle_properties_set": second, "next_cycle_properties_set": third,
                 "weights": after_first}]

    def expect_reinforce(which: str):
        keys = [f"{s}|{t}|{e}" for s, t, e in STAMPED_ROWS if (t == "BELONGS_TO") == (which == "belongs")]

        def check(rows: List[Dict[str, Any]]) -> bool:
            r = rows[0]
            w = r["weights"]
            return (r["statements"] >= 2 and all(n > 0 for n in r["first_properties_set"])
                    and all(close((w.get(k) or {}).get("w"), want) and (w.get(k) or {}).get("c") == "C1" for k in keys)
                    and all(n == 0 for n in r["second_same_cycle_properties_set"])             # the same cycle changes nothing
                    and all(n > 0 for n in r["next_cycle_properties_set"]))                    # another cycle does
        return check

    def decay() -> List[Dict[str, Any]]:
        seed()
        stmt = next(t for t, g in _stamped_statements(forms) if "BELONGS_TO" not in t and "(a:Task" in t)
        run(stmt, dict(STAMPED_PARAMS, rows=[{"src": "SCR-TSK-001", "rtype": "RELATES_TO", "dst": "SCR-TSK-002", "flow": STAMPED_FLOW}], cycle="C1"))
        decay_q = forms.decay_stamped_cypher("RELATES_TO")
        first = run(decay_q, dict(STAMPED_PARAMS, cycle="C1"))
        w1 = state()
        second = run(decay_q, dict(STAMPED_PARAMS, cycle="C1"))
        return [{"first_properties_set": first, "second_same_cycle_properties_set": second, "weights": w1}]

    def expect_decay(rows: List[Dict[str, Any]]) -> bool:
        r, w = rows[0], rows[0]["weights"]
        return (close((w.get("SCR-TSK-001|RELATES_TO|SCR-TSK-002") or {}).get("w"), want)                  # stamped this cycle: left alone
                and close((w.get("SCR-ISS-001|RELATES_TO|SCR-TSK-002") or {}).get("w"), decayed)           # unstamped: lowered
                and close((w.get("ZZZ-OTHER-001|RELATES_TO|SCR-TSK-002") or {}).get("w"), decayed)
                and (w.get("SCR-TSK-001|BELONGS_TO|scr") or {}).get("w") is None                           # another type: untouched
                and r["first_properties_set"] > 0 and r["second_same_cycle_properties_set"] == 0)

    out = [_check("stamped_reinforcement_by_label_formula_and_repeat_safe", forms.reinforcement_stamped_cypher("Task"),
                  lambda: reinforce("reinforce"), expect_reinforce("reinforce")),
           _check("stamped_belongs_to_by_label_formula_and_repeat_safe", forms.belongs_to_stamped_cypher("Task"),
                  lambda: reinforce("belongs"), expect_reinforce("belongs")),
           _check("stamped_decay_leaves_the_stamped_edge_and_lowers_the_unstamped_one", forms.decay_stamped_cypher("RELATES_TO"), decay, expect_decay)]
    try:
        fn.query("MATCH (n) DETACH DELETE n")
    except Exception:  # noqa: BLE001 - the statement run's own cleanup deletes the whole scratch graph
        pass
    return out


STAMPED_LOOKUP_NODES = 3000
STAMPED_LOOKUP_LABELLED_ROWS = 100
STAMPED_LOOKUP_UNLABELLED_ROWS = 25


STAMPED_INDEX_WAIT_S = 60.0     # shorter than the vector checks' wait: the statement run stays inside its time


def _ordinary_index_row(rows: List[Dict[str, Any]], label: str, prop: str) -> Optional[Dict[str, Any]]:
    for r in rows:
        labels = r.get("label")
        labels = labels if isinstance(labels, list) else [labels]
        props = r.get("properties") or []
        props = props if isinstance(props, list) else [props]
        if label in labels and prop in props and "vector" not in json.dumps(r.get("types") or {}).lower():
            return r
    return None


def stamped_lookup_cost_check(fn: GraphFunction, forms: Any, wait_s: Optional[float] = None,
                              sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic) -> Dict[str, Any]:
    """INFORMATIVE (required false): milliseconds per row of the stamped reinforcement text, 100 labelled rows (reinforcement_stamped_cypher('Task')) against
    25 unlabelled rows (reinforcement_stamped_cypher('')), on a scratch graph of STAMPED_LOOKUP_NODES nodes. The engine builds an index in the BACKGROUND, so the
    index on Task.record_id is waited for until CALL db.indexes() reads it OPERATIONAL (the helper the vector checks use) before anything is timed; the row
    says whether the index existed before this check, its status and the seconds waited, and when it did not come the time is reported as measured WITHOUT an
    index. An index this check created is dropped at the end. The graph function has no EXPLAIN operation and gets none, so the plan is not read and nothing
    here passes or fails on it."""
    def timed(cypher: str, rows: int) -> float:
        params = dict(STAMPED_PARAMS, rows=[{"src": f"S{i}", "rtype": "RELATES_TO", "dst": f"S{i + 1}", "flow": 1.0} for i in range(1, rows + 1)], cycle="L1")
        t0 = time.perf_counter()
        fn.query(cypher, params)
        return (time.perf_counter() - t0) * 1000.0

    def status_of(rows: List[Dict[str, Any]]) -> str:
        r = _ordinary_index_row(rows, "Task", "record_id")
        return "absent" if r is None else str(r.get("status", "")).upper() or "unknown"

    def run() -> List[Dict[str, Any]]:
        fn.query("MATCH (n:Task) DETACH DELETE n")
        existed = False
        try:
            existed = _ordinary_index_row(fn.query("CALL db.indexes()"), "Task", "record_id") is not None
        except Exception:  # noqa: BLE001 - the list is informative; without it the row says unknown
            existed = False
        fn.query(f"UNWIND range(1, {STAMPED_LOOKUP_NODES}) AS i CREATE (:Task {{record_id: 'S' + toString(i)}})")
        fn.query("UNWIND range(1, 200) AS i MATCH (a:Task {record_id: 'S' + toString(i)}), (b:Task {record_id: 'S' + toString(i + 1)}) CREATE (a)-[:RELATES_TO]->(b)")
        created, index_note = False, "existed before this check" if existed else None
        if not existed:
            try:
                fn.query("CREATE INDEX FOR (n:Task) ON (n.record_id)")
                created, index_note = True, "created by this check"
            except Exception as exc:  # noqa: BLE001 - an index that cannot be made is itself the finding
                index_note = f"not created: {str(exc)[:120]}"
        wait_s_ = STAMPED_INDEX_WAIT_S if wait_s is None else wait_s
        status, waited = "absent", {"waited_s": 0.0, "reads": 0, "limit_s": wait_s_}
        if created or existed:
            def not_ready(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
                st = status_of(rows)
                return [] if st == "OPERATIONAL" else [{"label": "Task", "property": "record_id", "status": st}]
            try:
                rows_, pending, waited = wait_until_operational(fn, not_ready, wait_s_, sleep=sleep, clock=clock)
                status = "OPERATIONAL" if not pending else pending[0]["status"]
            except Exception as exc:  # noqa: BLE001
                status = f"unreadable: {str(exc)[:100]}"
        with_index = status == "OPERATIONAL"
        labelled = timed(forms.reinforcement_stamped_cypher("Task"), STAMPED_LOOKUP_LABELLED_ROWS)
        unlabelled = timed(forms.reinforcement_stamped_cypher(""), STAMPED_LOOKUP_UNLABELLED_ROWS)
        if created:
            try:
                fn.query("DROP INDEX FOR (n:Task) ON (n.record_id)")
            except Exception as exc:  # noqa: BLE001
                index_note += f"; not dropped: {str(exc)[:100]}"
        return [{"nodes": STAMPED_LOOKUP_NODES, "index": index_note, "index_existed_before": existed, "index_status": status, "index_waited_s": waited["waited_s"],
                 "measured": "with an ordinary index on Task.record_id (OPERATIONAL)" if with_index else "WITHOUT an operational index: the labelled time is a scan",
                 "plan": "not read: the graph function has no EXPLAIN operation",
                 "labelled_rows": STAMPED_LOOKUP_LABELLED_ROWS, "labelled_ms": round(labelled, 1),
                 "per_row_labelled_ms": round(labelled / STAMPED_LOOKUP_LABELLED_ROWS, 2),
                 "unlabelled_rows": STAMPED_LOOKUP_UNLABELLED_ROWS, "unlabelled_ms": round(unlabelled, 1),
                 "per_row_unlabelled_ms": round(unlabelled / STAMPED_LOOKUP_UNLABELLED_ROWS, 2)}]

    out = _check("stamped_flow_weight_lookup_cost_informative", forms.reinforcement_stamped_cypher(""), run, lambda rows: bool(rows), required=False)
    try:
        fn.query("MATCH (n:Task) DETACH DELETE n")
    except Exception:  # noqa: BLE001
        pass
    return out


LOOKUP_NODES = 3000
LOOKUP_ROWS = 200


def lookup_cost_check(fn: GraphFunction, forms: Any) -> Dict[str, Any]:
    """INFORMATIVE (required false), ENC-TSK-T85-0K: what an unlabelled node lookup costs on this engine. The graph function has no EXPLAIN
    operation and gets none, so the plan is not read; the cost is MEASURED instead: the reinforcement statement as written
    (a {record_id: ...} with no label) against the same statement with the label named, on a scratch graph of LOOKUP_NODES nodes with an
    ordinary index on the label's record_id, for LOOKUP_ROWS rows; then the same neighbours form. Wall clock including the invoke; the
    numbers say whether the unlabelled form scans (its time grows with the graph) and what the labelled form gains."""
    label = "LookupT"

    def timed(cypher: str, params: Dict[str, Any], n: int = 3) -> float:
        best = None
        for _ in range(n):
            t0 = time.perf_counter()
            fn.query(cypher, params)
            ms = (time.perf_counter() - t0) * 1000.0
            best = ms if best is None or ms < best else best
        return round(best or 0.0, 1)

    def run() -> List[Dict[str, Any]]:
        fn.query(f"MATCH (n:{label}) DETACH DELETE n")
        fn.query(f"UNWIND range(1, {LOOKUP_NODES}) AS i CREATE (:{label} {{record_id: 'L' + toString(i)}})")
        try:
            fn.query(f"CREATE INDEX FOR (n:{label}) ON (n.record_id)")
        except Exception as exc:  # noqa: BLE001 - an index that cannot be made is itself the finding
            index = f"not created: {str(exc)[:120]}"
        else:
            index = "created"
        fn.query(f"UNWIND range(1, {LOOKUP_ROWS}) AS i MATCH (a:{label} {{record_id: 'L' + toString(i)}}), "
                 f"(b:{label} {{record_id: 'L' + toString(i + 1)}}) CREATE (a)-[:RELATED_TO]->(b)")
        rows = [{"src": f"L{i}", "rtype": "RELATED_TO", "dst": f"L{i + 1}", "flow": 1.0} for i in range(1, LOOKUP_ROWS + 1)]
        params = {"rows": rows, "delta": 0.5, "mu": 0.1, "default": 1.0}
        unlabelled = timed(forms.REINFORCEMENT_TRIPLES_CYPHER, params)
        labelled_q = forms.REINFORCEMENT_TRIPLES_CYPHER.replace("(a {record_id", f"(a:{label} {{record_id").replace("(b {record_id", f"(b:{label} {{record_id")
        labelled = timed(labelled_q, params)
        neigh_q = forms.neighbors_cypher("-", "-", None, 2, returns="neighbor.record_id AS nid")
        neighbours = timed(neigh_q, {"record_id": "L1", "project_id": None, "limit": 100})
        return [{"nodes": LOOKUP_NODES, "rows": LOOKUP_ROWS, "index": index, "reinforcement_unlabelled_ms": unlabelled,
                 "reinforcement_labelled_ms": labelled, "neighbours_ms": neighbours,
                 "per_row_unlabelled_ms": round(unlabelled / LOOKUP_ROWS, 2), "per_row_labelled_ms": round(labelled / LOOKUP_ROWS, 2)}]

    out = _check("flow_weight_lookup_cost_informative", forms.REINFORCEMENT_TRIPLES_CYPHER, run, lambda rows: bool(rows), required=False)
    try:
        fn.query(f"MATCH (n:{label}) DETACH DELETE n")
    except Exception:  # noqa: BLE001 - the statement run's own cleanup deletes the whole scratch graph
        pass
    return out


def _backup_module() -> Any:
    """neo4j_backup/lambda_function.py loaded by path, so the check runs the SAME page statements the exporter sends."""
    import importlib.util
    import os as _os

    here = _os.path.dirname(_os.path.abspath(__file__))
    path = _os.path.normpath(_os.path.join(here, "..", "..", "backend", "lambda", "neo4j_backup", "lambda_function.py"))
    spec = importlib.util.spec_from_file_location("neo4j_backup_for_plane", path)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def export_page_checks(fn: GraphFunction) -> List[Dict[str, Any]]:
    """The exporter's two FalkorDB page statements run on the scratch graph with a read-back (ENC-TSK-T85-0J): ids are integers and keyset
    paging by id works; a node that carries a vector returns it as a LIST OF NUMBERS (the export needs the floats); the relationship page
    carries integer start/end ids that are the node ids and the end keys."""
    bk = _backup_module()
    out: List[Dict[str, Any]] = []
    # The exporter's statements read EVERY node of a graph, so these cases run on their own, empty key: the run's scratch graph already holds
    # what the other cases seeded (statement run 51592622819 read the first run's graph as "not exactly 2 nodes"). The expectations stay exact.
    run_graph = fn.graph
    fn.graph = f"{run_graph}-exp"

    def seed() -> None:
        fn.query("MATCH (n) DETACH DELETE n")  # the key is this check's own; empty it before every seeding
        fn.query("CREATE (a:ExpA {record_id: 'E1', title: 't', embedding: vecf32([0.5, 0.25, 0.125, 1.0, 2.0, 3.0, 4.0, 5.0])}), "
                 "(b:ExpA {record_id: 'E2'}), (a)-[:RELATED_TO {w: 1}]->(b)")

    def nodes() -> List[Dict[str, Any]]:
        seed()
        rows = fn.query(bk.NODE_PAGE_CYPHER_FALKORDB, {"min_id": 0, "page": 10})
        one = fn.query(bk.NODE_PAGE_CYPHER_FALKORDB, {"min_id": 0, "page": 1})
        nxt = fn.query(bk.NODE_PAGE_CYPHER_FALKORDB, {"min_id": one[0]["eid"] + 1, "page": 10}) if one else []
        return [{"rows": rows, "first_page": one, "next_page": nxt}]

    def nodes_ok(r: List[Dict[str, Any]]) -> bool:
        d = r[0]
        rows = d["rows"]
        by = {x["props"].get("record_id"): x for x in rows}
        vec = by.get("E1", {}).get("props", {}).get("embedding")
        return (len(rows) == 2 and all(isinstance(x["eid"], int) and isinstance(x["labels"], list) and x["labels"] == ["ExpA"] for x in rows)
                and isinstance(vec, list) and len(vec) == 8 and all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in vec)
                and abs(vec[0] - 0.5) < 1e-6 and len(d["first_page"]) == 1 and len(d["next_page"]) == 1
                and d["next_page"][0]["eid"] > d["first_page"][0]["eid"]
                and {d["first_page"][0]["eid"], d["next_page"][0]["eid"]} == {x["eid"] for x in rows})

    out.append(_check("exporter_node_page_by_id_with_vector_as_list", bk.NODE_PAGE_CYPHER_FALKORDB, nodes, nodes_ok))

    def rels() -> List[Dict[str, Any]]:
        seed()
        n = {x["props"].get("record_id"): x["eid"] for x in fn.query(bk.NODE_PAGE_CYPHER_FALKORDB, {"min_id": 0, "page": 10})}
        return [{"rows": fn.query(bk.REL_PAGE_CYPHER_FALKORDB, {"min_id": 0, "page": 10}), "ids": n}]

    def rels_ok(r: List[Dict[str, Any]]) -> bool:
        rows, ids = r[0]["rows"], r[0]["ids"]
        if len(rows) != 1:
            return False
        x = rows[0]
        return (isinstance(x["eid"], int) and x["type"] == "RELATED_TO" and x["props"].get("w") == 1
                and x["start_eid"] == ids.get("E1") and x["end_eid"] == ids.get("E2")
                and x["start_key"] == "E1" and x["end_key"] == "E2"
                and x["start_labels"] == ["ExpA"] and x["end_labels"] == ["ExpA"])

    out.append(_check("exporter_relationship_page_by_id_with_end_keys", bk.REL_PAGE_CYPHER_FALKORDB, rels, rels_ok))
    try:
        fn.query("MATCH (n) DETACH DELETE n")  # leaves at most an empty key
    except Exception:  # noqa: BLE001 - nothing else reads this key
        pass
    finally:
        fn.graph = run_graph
    return out


def derived_index_spec() -> List[Tuple[str, str, int]]:
    """(label, property, dimension) for every vector index the seam uses: labels and property from
    graph_repo.VECTOR_INDEXES, dimension from embedding.EMBEDDING_DIMENSIONS (the Titan V2 request that produces
    every stored embedding)."""
    graph_repo, embedding = _seam_modules()
    spec = []
    for (label, prop) in sorted(graph_repo.VECTOR_INDEXES):
        if prop != embedding.EMBEDDING_PROPERTY:
            raise RuntimeError(f"vector index property {prop!r} differs from the embedding property "
                               f"{embedding.EMBEDDING_PROPERTY!r}")
        spec.append((label, prop, int(embedding.EMBEDDING_DIMENSIONS)))
    return spec


INDEX_WAIT_S = 300.0      # upper limit: an index on this graph builds in seconds to a few minutes, and a search on one that is not ready
INDEX_WAIT_STEP_S = 3.0   # gives missing or no hits WITHOUT an error (run 51570227526 said passed while Task read "[Indexing] 0/5114")


def _status_text(row: Optional[Dict[str, Any]]) -> str:
    return "(no such index in the engine's list)" if row is None else str(row.get("status", "")) or "(the engine reports no status)"


def wait_until_operational(fn: "GraphFunction", not_ready: Callable[[List[Dict[str, Any]]], List[Dict[str, Any]]],
                           wait_s: float = INDEX_WAIT_S, step_s: float = INDEX_WAIT_STEP_S,
                           sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic
                           ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    """Read CALL db.indexes() until not_ready(rows) is empty or wait_s seconds have passed. Returns (the last rows, what is still not
    ready, {waited_s, reads, limit_s}). Only the engine's own word OPERATIONAL counts as ready."""
    t0 = clock()
    reads = 0
    while True:
        rows = fn.query("CALL db.indexes()")
        reads += 1
        pending = not_ready(rows)
        waited = clock() - t0
        if not pending or waited >= wait_s:
            return rows, pending, {"waited_s": round(waited, 1), "reads": reads, "limit_s": wait_s}
        sleep(min(step_s, max(wait_s - waited, 0.0)))


def _prop_types(row: Dict[str, Any], prop: str) -> Optional[str]:
    """The engine returns ONE row per label: `properties` is a list and `types` a map by property (e.g. {"embedding": ["VECTOR"],
    "record_id": ["RANGE"]}). Returns the lower-cased types of THIS property, or None when the engine gives none for it."""
    types = row.get("types")
    if isinstance(types, dict) and prop in types:
        return json.dumps(types[prop]).lower()
    return None


def _vector_row(rows: List[Dict[str, Any]], label: str, prop: str) -> Optional[Dict[str, Any]]:
    for r in rows:
        labels = r.get("label")
        labels = labels if isinstance(labels, list) else [labels]
        props = r.get("properties") or []
        props = props if isinstance(props, list) else [props]
        if label not in labels or prop not in props:
            continue
        kind = _prop_types(r, prop)
        if kind is None:
            kind = json.dumps(r.get("types") or {}).lower()
        if "vector" in kind:
            return r
    return None


# ------------------------------------------------------------------------------------------------
# ENC-TSK-T87-1F: named option sets of the vector index (ENC-ISS-A36: the live index missed neighbours beyond ties). The set is chosen by the ENDING of
# the graph key, so no workflow input is needed: a key ending -ixa, -ixb, -ixc or -ixd takes that set; any other ending of the form -ix<word> is REFUSED; the live
# key takes LIVE_VECTOR_SET (set by a reviewed pull request). The evidence shows the options the ENGINE reports.
#   default / ixa: no options beyond dimension and similarity (what a fresh build gives)          ixb: efRuntime 500, the rest default
#   ixc: M 32, efConstruction 400, efRuntime 500                                           ixd: M 32, efConstruction 400, efRuntime 2000
# ------------------------------------------------------------------------------------------------
VECTOR_DEFAULT_OPTIONS = {"M": 16, "efConstruction": 200, "efRuntime": 10}      # the engine's own defaults, as the live index reports them
VECTOR_SETS: Dict[str, Dict[str, int]] = {"default": {}, "ixa": {}, "ixb": {"efRuntime": 500}, "ixc": {"M": 32, "efConstruction": 400, "efRuntime": 500},
                                    "ixd": {"M": 32, "efConstruction": 400, "efRuntime": 2000}}
VECTOR_KEY_ENDING_RE = re.compile(r"-(ix[a-z0-9]+)$")
LIVE_GRAPH_KEY = "enceladus"
# ENC-TSK-T87-1M: the live key takes set ixd (M 32, efConstruction 400, efRuntime 2000). Earlier experiments missed the limits of ENC-ISS-A36 by a little: ixb (efRuntime 500 alone,
# evidence 0f47217dfbc848eb99afb3f3602bdb77: 15 missing beyond ties against 14, vector_search partial 0.9953 against 0.999) and ixc (evidence 8c494fee9ce14bc69653a5b69192d996:
# one record beyond ties missing in vector_search, 212 of 213 = 0.9953). Evidence of the ixd read comparison (passed every fixed limit: 0 missing beyond ties, every share 1.0, longest call 2.6 s): read comparison run 51910419163, documents 2c5be4a86a28460a81b14c029fff8d41 (vectors, pairs) and 944f1eb2a7284dc7b8c95c9a94dc4f24 (statements); index build run 51910286703, evidence ad68e00e.
# The way back is this line set to "default" and the same command (ensure-indexes, dry run first, then apply between :35 and :25): it rebuilds every index whose reported options differ from the defaults.
LIVE_VECTOR_SET = "ixd"
VECTOR_OPTION_KEYS = ("dimension", "similarityFunction", "M", "efConstruction", "efRuntime")


KEY_RUN_TS_RE = re.compile(r"(?<![0-9A-Za-z])(\d{8}T\d{6}Z)(?![0-9A-Za-z])")


def run_ts_from_key(graph: str) -> str:
    """The export run a rehearsal key was loaded from, when the key NAMES it (rehearsal-20261226T043847Z-ixb): read-compare then takes the export vectors of
    vector_top_k and pair_set_exact from that run, not from the latest one. No workflow input is needed (the workflow refuses run_ts for read-compare)."""
    m = KEY_RUN_TS_RE.search(graph)
    return m.group(1) if m else ""


class VectorSetRefused(Exception):
    """A key ending -ix<word> that names no set: nothing is read or written."""


def vector_set_for_key(graph: str) -> Tuple[str, Dict[str, int]]:
    m = VECTOR_KEY_ENDING_RE.search(graph)
    if m:
        if m.group(1) not in VECTOR_SETS:
            raise VectorSetRefused(f"the key ending -{m.group(1)} names no vector option set (known: {', '.join(sorted(k for k in VECTOR_SETS if k.startswith('ix')))})")
        return m.group(1), dict(VECTOR_SETS[m.group(1)])
    name = LIVE_VECTOR_SET if graph == LIVE_GRAPH_KEY else "default"
    return name, dict(VECTOR_SETS[name])


def vector_options_clause(dim: int, options: Dict[str, int]) -> str:
    extra = "".join(f", {k}: {int(v)}" for k, v in options.items())
    return f"OPTIONS {{dimension: {int(dim)}, similarityFunction: 'cosine'{extra}}}"


def engine_vector_options(row: Optional[Dict[str, Any]], prop: str) -> Optional[Dict[str, Any]]:
    """The options the ENGINE reports for the vector index of this property (db.indexes() row, `options` by property or flat, a map or its JSON text);
    only the known option names, matched without regard to case. None when the engine reports none."""
    if not row:
        return None
    opts = row.get("options")
    if isinstance(opts, str):
        try:
            opts = json.loads(opts)
        except ValueError:
            return None
    if isinstance(opts, dict) and isinstance(opts.get(prop), dict):
        opts = opts[prop]
    if not isinstance(opts, dict):
        return None
    lowered = {str(k).lower(): v for k, v in opts.items()}
    out = {k: lowered[k.lower()] for k in VECTOR_OPTION_KEYS if k.lower() in lowered}
    return out or None


def vector_options_differ(reported: Optional[Dict[str, Any]], options: Dict[str, int]) -> List[str]:
    """The option names whose reported value is not the wanted one (wanted = the engine defaults overlaid with the set's own). Nothing reported = all differ."""
    wanted = {**VECTOR_DEFAULT_OPTIONS, **options}
    if reported is None:
        return sorted(wanted)
    # an option the engine does not report is only a difference when the set asked for it by name: a default is never rebuilt on a missing word
    return sorted(k for k, v in wanted.items() if (reported.get(k) != v if k in reported else k in options))


VECTOR_DROP_CANDIDATES = ("DROP VECTOR INDEX FOR (n:{label}) ON (n.{prop})", "DROP INDEX FOR (n:{label}) ON (n.{prop})", "DROP INDEX ON :{label}({prop})")


def drop_vector_index(fn: "GraphFunction", label: str, prop: str) -> Dict[str, Any]:
    """Drop one vector index with the first statement the engine accepts (the drop is not documented for vector indexes: every candidate tried is
    named with the engine's word, and the index must be gone from db.indexes() afterwards)."""
    tried: List[Dict[str, str]] = []
    for form in VECTOR_DROP_CANDIDATES:
        text = form.format(label=_ident(label) if "{label}" in form and "FOR" in form else label, prop=_ident(prop) if "FOR" in form else prop)
        try:
            fn.query(text)
        except Exception as exc:  # noqa: BLE001
            tried.append({"statement": text, "error": str(exc)[:200]})
            continue
        gone = _vector_row(fn.query("CALL db.indexes()"), label, prop) is None
        tried.append({"statement": text, "accepted": True, "gone": gone})
        if gone:
            return {"statement": text, "gone": True, "tried": tried}
    return {"statement": None, "gone": False, "tried": tried}


DRP_LABEL = "DrpT"


def vector_index_drop_checks(fn: "GraphFunction", wait_s: Optional[float] = None, sleep: Callable[[float], None] = time.sleep,
                             clock: Callable[[], float] = time.monotonic) -> List[Dict[str, Any]]:
    """ENC-TSK-T87-1F, on the scratch key only: create a 4-dimension vector index WITH options, read the options the engine reports, drop it with the
    statement the engine accepts, prove it gone, create it again with other options and read them again (the rebuild the live key would go through)."""
    def run() -> List[Dict[str, Any]]:
        fn.query(f"CREATE (:{DRP_LABEL} {{record_id: 'D1', embedding: vecf32([0.5, 0.25, 0.125, 1.0])}})")

        def build(opts: Dict[str, int]) -> Optional[Dict[str, Any]]:
            fn.query(f"CREATE VECTOR INDEX FOR (n:{DRP_LABEL}) ON (n.embedding) " + vector_options_clause(4, opts))

            def not_ready(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
                r = _vector_row(rows, DRP_LABEL, "embedding")
                return [] if r is not None and str(r.get("status", "")).upper() == "OPERATIONAL" else [{"label": DRP_LABEL, "status": _status_text(r)}]

            rows, pending, waited = wait_until_operational(fn, not_ready, INDEX_WAIT_S if wait_s is None else wait_s, sleep=sleep, clock=clock)
            if pending:
                raise RuntimeError(f"index not operational: {pending}")
            return engine_vector_options(_vector_row(rows, DRP_LABEL, "embedding"), "embedding")

        first = build({"efRuntime": 77})
        dropped = drop_vector_index(fn, DRP_LABEL, "embedding")
        second = build({"M": 24, "efConstruction": 300, "efRuntime": 55}) if dropped["gone"] else None
        return [{"first_reported": first, "drop": dropped, "second_reported": second}]

    def expect(rows: List[Dict[str, Any]]) -> bool:
        r = rows[0]
        return bool(r["first_reported"] and r["first_reported"].get("efRuntime") == 77 and r["drop"]["gone"] and r["second_reported"]
                    and r["second_reported"].get("M") == 24 and r["second_reported"].get("efConstruction") == 300 and r["second_reported"].get("efRuntime") == 55)

    return [_check("vector_index_options_and_drop", "CREATE VECTOR INDEX ... OPTIONS {M, efConstruction, efRuntime}; DROP; CREATE", run, expect, required=False)]


def ensure_vector_indexes(fn: "GraphFunction", spec: Optional[List[Tuple[str, str, int]]] = None,
                          wait_s: float = INDEX_WAIT_S, sleep: Callable[[float], None] = time.sleep,
                          clock: Callable[[], float] = time.monotonic, set_name: str = "default", options: Optional[Dict[str, int]] = None) -> Dict[str, Any]:
    """Idempotent: create each cosine vector index, report created / already_existed / error per label, then read the engine's list
    until every wanted index is OPERATIONAL (an index still under construction answers a search with no hits and no error). ENC-TSK-T87-1F: the
    options of the named set (none for default and ixa) are part of the CREATE, and the evidence names the options the ENGINE reports per label."""
    spec = spec if spec is not None else derived_index_spec()
    options = dict(options or {})
    results: List[Dict[str, Any]] = []
    for label, prop, dim in spec:
        cypher = (f"CREATE VECTOR INDEX FOR (n:{_ident(label)}) ON (n.{_ident(prop)}) " + vector_options_clause(dim, options))
        row: Dict[str, Any] = {"label": label, "property": prop, "dimension": dim, "similarity": "cosine"}
        try:
            fn.query(cypher)
            row["outcome"] = "created"
        except Exception as exc:  # noqa: BLE001
            msg = str(exc)
            head = error_head(exc).lower()
            row["outcome"] = "already_existed" if "already" in head and "index" in head else "error"
            if row["outcome"] == "error":
                row["error"] = msg[:300]
        results.append(row)
    evidence: Dict[str, Any] = {"command": "ensure-vector-indexes", "graph": fn.graph, "indexes": results,
                                "derived_from": "graph_repo.VECTOR_INDEXES and embedding.EMBEDDING_DIMENSIONS",
                                "vector_set": {"name": set_name, "asked": {**VECTOR_DEFAULT_OPTIONS, **options} if options else "engine defaults (nothing asked)"}}

    def not_ready(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        out = []
        for label, prop, _dim in spec:
            r = _vector_row(rows, label, prop)
            if r is None or str(r.get("status", "")).upper() != "OPERATIONAL":
                out.append({"label": label, "property": prop, "status": _status_text(r)})
        return out

    try:
        rows, pending, waited = wait_until_operational(fn, not_ready, wait_s, sleep=sleep, clock=clock)
        evidence["engine_index_list"] = rows
        evidence["wait"] = waited
        evidence["not_operational_after_wait"] = pending
    except Exception as exc:  # noqa: BLE001 - without the list nothing can be proven ready
        evidence["engine_index_list"] = f"unavailable: {str(exc)[:150]}"
        evidence["not_operational_after_wait"] = [{"label": l, "property": p, "status": "(the list could not be read)"} for l, p, _d in spec]
    # the options the ENGINE reports, per label, beside what was asked
    reported: Dict[str, Any] = {}
    if isinstance(evidence.get("engine_index_list"), list):
        for label, prop, _dim in spec:
            reported[label] = engine_vector_options(_vector_row(evidence["engine_index_list"], label, prop), prop)
    evidence["engine_reported_options"] = reported
    mismatch = {l: vector_options_differ(r, options) for l, r in reported.items() if options and vector_options_differ(r, options)}
    evidence["options_mismatch"] = mismatch
    evidence["passed"] = (bool(results) and all(r["outcome"] in ("created", "already_existed") for r in results)
                          and not evidence["not_operational_after_wait"] and not mismatch)
    return evidence


def _is_vector(value: Any) -> bool:
    return (isinstance(value, list) and len(value) >= VECTOR_MIN_DIM
            and all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in value))


def _non_primitive(value: Any) -> bool:
    """A value neither engine can store as a property (ENC-TSK-T85-0N): a map, or a list that holds a map or a list. FalkorDB
    refuses them (statement run 51562078443: a nested map failed every upsert); Neo4j refuses them too, so a Neo4j export
    should hold none, and the dry run counts them to prove it."""
    if isinstance(value, dict):
        return True
    return isinstance(value, list) and any(isinstance(x, (dict, list)) for x in value)


def _count_non_primitive(counts: Dict[str, int], examples: List[Dict[str, Any]], owner: str, ident: str,
                         props: Dict[str, Any]) -> None:
    for k, v in props.items():
        if _non_primitive(v) and not _is_vector(v):
            counts[f"{owner}.{k}"] = counts.get(f"{owner}.{k}", 0) + 1
            if len(examples) < 5:
                examples.append({"where": f"{owner}.{k}", "id": ident})


def _split_vectors(props: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, List[float]]]:
    plain = {k: v for k, v in props.items() if not _is_vector(v)}
    vecs = {k: v for k, v in props.items() if _is_vector(v)}
    return plain, vecs


def _batches(rows: List[Any], n: int = BATCH, max_bytes: int = BATCH_BYTES) -> Iterable[List[Any]]:
    """At most ``n`` rows and about ``max_bytes`` of JSON per batch (a row larger than the byte bound goes alone)."""
    batch: List[Any] = []
    size = 0
    for row in rows:
        rb = len(json.dumps(row, default=str))
        if batch and (len(batch) >= n or size + rb > max_bytes):
            yield batch
            batch, size = [], 0
        batch.append(row)
        size += rb
    if batch:
        yield batch


def export_load(fn: GraphFunction, s3: Any, bucket: str, prefix: str, run_id: str, dry_run: bool = False,
                vectors: str = "", run_ts: str = "", parity: bool = False) -> Dict[str, Any]:
    """``vectors`` says what to do with embedding-like properties (lists of 32 or more numbers): ``vecf32`` stores
    them as the engine's vector type, ``plain`` as ordinary lists, ``skip`` leaves them out. Left empty, a load
    that sees any refuses to start (a dry run reports them)."""
    if vectors not in ("", "vecf32", "plain", "skip"):
        raise ValueError(f"unknown --vectors mode {vectors!r}")
    prefix = prefix.rstrip("/") + "/"
    if parity:   # ENC-TSK-T85-1C: the production export, by the key's name only: the fixed prefix, env prod, vectors skip, no source host
        if prefix != PARITY_PREFIX or run_ts != PARITY_RUN_TS or vectors == "plain" or vectors == "vecf32":
            raise EmptyRefused("parity mode reads the fixed production prefix and run, and loads with vectors skip only")
    block, nodes_raw, rels_raw = read_export(s3, bucket, prefix, PARITY_PLANE if parity else "gamma", run_ts)
    manifest = block["manifest"]
    run_prefix = manifest["prefix"]
    evidence: Dict[str, Any] = {"command": "export-load", "run_id": run_id, "graph": fn.graph, "dry_run": dry_run,
                                "run_prefix": run_prefix, "latest": block["latest"], "integrity": block["integrity"],
                                **({"parity_key": True, "source": "withheld (production export)"} if parity else {"source": manifest.get("source")}),
                                "source_schema": summarize_schema(block["schema"]),
                                "manifest_counts": {
                                    "nodes": manifest.get("node_count"), "relationships": manifest.get("rel_count"),
                                    "per_label": manifest.get("per_label_counts"),
                                    "per_type": manifest.get("per_type_counts")}}

    by_labels: Dict[Tuple[Tuple[str, ...], Tuple[str, ...]], List[Dict[str, Any]]] = collections.defaultdict(list)
    first_label: Dict[str, str] = {}
    unlabeled: List[Dict[str, Any]] = []
    vector_fields: Dict[str, Dict[str, Any]] = {}
    n_total = 0
    node_labels: Dict[str, List[str]] = {}
    label_mismatch = {"count": 0, "examples": []}
    np_nodes: Dict[str, int] = {}
    np_rels: Dict[str, int] = {}
    np_examples: List[Dict[str, Any]] = []
    census = EdgeLabelCensus()
    for row in _read_ndjson_gz(nodes_raw):
        nid, labels, props = _node_fields(row)
        key = tuple(sorted(labels))
        census.add(labels, props)
        _count_non_primitive(np_nodes, np_examples, ":".join(key) or "(no label)", nid, props)
        plain, vecs = _split_vectors(props)
        for vk, vv in vecs.items():
            f = vector_fields.setdefault(f"{':'.join(key)}.{vk}", {"nodes": 0, "dimensions": set()})
            f["nodes"] += 1
            f["dimensions"].add(len(vv))
        if vectors == "plain":
            plain, vecs = props, {}
        elif vectors == "skip":
            vecs = {}
        n_total += 1
        node_labels[nid] = list(key)
        first_label[nid] = key[0] if key else ""
        if not key:  # "CREATE (n:)" is a syntax error; list the node with its reason instead
            unlabeled.append({"id": nid, "reason": "node has no label"})
            continue
        by_labels[(key, tuple(sorted(vecs)))].append({"id": nid, "props": plain, "vecs": vecs})

    by_rel: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
    not_loaded: List[Dict[str, Any]] = []
    r_total = 0
    for row in _read_ndjson_gz(rels_raw):
        rtype, start, end, props = _rel_fields(row)
        _count_non_primitive(np_rels, np_examples, rtype, f"{start}->{end}", props)
        r_total += 1
        # the writer also records each end's labels on the relationship row: a disagreement with the node rows is a torn export
        for end_name, eid, recorded in (("start", start, row.get("start_labels")), ("end", end, row.get("end_labels"))):
            if eid in node_labels and sorted(recorded or []) != node_labels[eid]:
                label_mismatch["count"] += 1
                if len(label_mismatch["examples"]) < 3:
                    label_mismatch["examples"].append({"relationship": f"{start}->{end}", "end": end_name,
                                                       "node_rows_say": node_labels[eid], "relationship_row_says": recorded})
        if start not in first_label:
            not_loaded.append({"type": rtype, "start": start, "end": end, "reason": "start node missing from export"})
        elif end not in first_label:
            not_loaded.append({"type": rtype, "start": start, "end": end, "reason": "end node missing from export"})
        elif not first_label[start] or not first_label[end]:
            not_loaded.append({"type": rtype, "start": start, "end": end, "reason": "an endpoint has no label"})
        else:
            by_rel[(first_label[start], rtype, first_label[end])].append({"s": start, "e": end, "props": props})
    evidence["export_rows"] = {"nodes": n_total, "relationships": r_total}
    # the export agrees with itself: rows read = lines the writer counted = counts it wrote into the manifest and latest.json
    consistency = {
        "nodes": [n_total, block["integrity"]["nodes"]["lines_in_manifest"], manifest.get("node_count"), block["latest"].get("node_count")],
        "relationships": [r_total, block["integrity"]["relationships"]["lines_in_manifest"], manifest.get("rel_count"),
                          block["latest"].get("rel_count")]}
    evidence["export_consistent"] = (len(set(consistency["nodes"])) == 1 and len(set(consistency["relationships"])) == 1
                                     and label_mismatch["count"] == 0)
    evidence["consistency_rows_lines_manifest_latest"] = consistency
    evidence["endpoint_label_mismatches"] = label_mismatch
    evidence["non_primitive_properties"] = {"nodes": np_nodes, "relationships": np_rels,
                                            "total": sum(np_nodes.values()) + sum(np_rels.values()),
                                            "examples": np_examples}
    evidence["edge_label_census"] = census.summary()  # ENC-TSK-T85-0P: what the labelled edge match would skip (0 = ship as is)
    evidence["vector_fields"] = {k: {"nodes": v["nodes"], "dimensions": sorted(v["dimensions"])}
                                 for k, v in sorted(vector_fields.items())}
    evidence["vectors_mode"] = vectors or "(not chosen)"
    evidence["nodes_not_loaded"] = unlabeled
    try:  # the target must be empty: a second run or a wrong key would add a second copy to a graph in use
        existing = int(fn.query("MATCH (n) RETURN count(n) AS c")[0]["c"])
        evidence["existing_nodes_in_target"] = existing
        evidence["target_is_empty"] = existing == 0
    except Exception as exc:  # noqa: BLE001
        existing = None
        evidence["existing_nodes_in_target"] = f"unknown: {str(exc)[:200]}"
        evidence["target_is_empty"] = None
    if not evidence["export_consistent"] and not dry_run:
        raise ExportFormatError("the export does not agree with itself (rows, lines, manifest counts, latest.json counts, endpoint "
                                "labels); nothing is loaded; the dry run lists the numbers")
    if evidence["non_primitive_properties"]["total"] and not dry_run:
        raise ValueError("the export carries " + str(evidence["non_primitive_properties"]["total"])
                         + " map or nested-list property value(s) that the second engine refuses (the dry run lists them); "
                         "a batch holding one would fail mid-load, so nothing is loaded")
    if vector_fields and not vectors and not dry_run:
        raise ValueError("the export carries vector properties " + ", ".join(sorted(vector_fields))
                         + "; pass --vectors vecf32, plain or skip (see the dry run for what was seen)")
    if dry_run:
        evidence["not_loaded"] = not_loaded
        evidence["passed"] = None
        return evidence
    if existing != 0:
        evidence["refused"] = ("target graph is not empty (or its size could not be read); nothing was loaded: "
                               "use a fresh --graph key")
        evidence["passed"] = False
        return evidence

    labels_used = sorted({k[0][0] for k in by_labels if k[0]})
    for label in labels_used:
        fn.query(f"CREATE INDEX FOR (n:{_ident(label)}) ON (n.{EID})")
    for (labels, vec_keys), rows in by_labels.items():
        label_expr = ":".join(_ident(x) for x in labels)
        vec_sets = "".join(f", n.{_ident(k)} = vecf32(r.vecs.{_ident(k)})" for k in vec_keys)
        for chunk in _batches(rows):
            fn.query(f"UNWIND $rows AS r CREATE (n:{label_expr}) SET n = r.props, n.{EID} = r.id{vec_sets}",
                     {"rows": chunk})
    for (l1, rtype, l2), rows in by_rel.items():
        for chunk in _batches(rows):
            fn.query(
                f"UNWIND $rows AS r MATCH (a:{_ident(l1)} {{{EID}: r.s}}), (b:{_ident(l2)} {{{EID}: r.e}}) "
                f"CREATE (a)-[x:{_ident(rtype)}]->(b) SET x = r.props", {"rows": chunk})
    got_labels = {r["label"]: r["c"] for r in fn.query(
        "MATCH (n) UNWIND labels(n) AS label RETURN label, count(n) AS c")}
    got_types = {r["t"]: r["c"] for r in fn.query("MATCH ()-[r]->() RETURN type(r) AS t, count(r) AS c")}
    got_nodes = fn.query("MATCH (n) RETURN count(n) AS c")[0]["c"]
    got_rels = fn.query("MATCH ()-[r]->() RETURN count(r) AS c")[0]["c"]
    fn.query(f"MATCH (n) REMOVE n.{EID}")
    for label in labels_used:
        try:
            fn.query(f"DROP INDEX FOR (n:{_ident(label)}) ON (n.{EID})")
        except Exception as exc:  # noqa: BLE001 - an index left behind is harmless but is reported
            evidence.setdefault("index_drop_errors", []).append(f"{label}: {str(exc)[:120]}")

    want_labels = manifest.get("per_label_counts") or {}
    want_types = manifest.get("per_type_counts") or {}
    label_diff = {k: {"manifest": want_labels.get(k), "graph": got_labels.get(k)}
                  for k in sorted(set(want_labels) | set(got_labels)) if want_labels.get(k) != got_labels.get(k)}
    type_diff = {k: {"manifest": want_types.get(k), "graph": got_types.get(k)}
                 for k in sorted(set(want_types) | set(got_types)) if want_types.get(k) != got_types.get(k)}
    listed = len(not_loaded)
    unexplained = (manifest.get("rel_count") or r_total) - got_rels - listed
    evidence.update({"graph_counts": {"nodes": got_nodes, "relationships": got_rels},
                     "label_differences": label_diff, "type_differences": type_diff,
                     "not_loaded": not_loaded, "not_loaded_count": listed,
                     "relationships_unexplained": unexplained})
    evidence["nodes_not_loaded_count"] = len(unlabeled)
    nodes_equal = got_nodes + len(unlabeled) == manifest.get("node_count") and not label_diff
    # V1 as filed: every count equals the manifest, and any relationship that is not loaded is listed with its reason
    evidence["passed"] = bool(nodes_equal and unexplained == 0
                              and all(d["graph"] == d["manifest"] - sum(
                                  1 for nl in not_loaded if nl["type"] == t) for t, d in type_diff.items()))
    return evidence


# ------------------------------------------------------------------------------------------------
# compare-graphs (ENC-TSK-T85-0Q): the loaded graph against a verified export, READ ONLY on both sides. Counts alone can hide an add
# and a delete that offset, so it also compares the key of every node (record_id, else project_id) as missing and extra COUNTS per
# label set and a sha256 of each side's sorted keys; no key appears in the output.
COMPARE_PAGE = 2000


def _label_key(labels: Any) -> str:
    return ":".join(sorted(labels or [])) or "(no label)"


def _digest(keys: List[str]) -> str:
    import hashlib

    h = hashlib.sha256()
    for k in sorted(keys):
        h.update(k.encode("utf-8"))
        h.update(b"\n")
    return h.hexdigest()


def _node_key(labels: Any, record_id: Any, project_id: Any) -> Tuple[str, Optional[str]]:
    """(label set, key): record_id with any 'type#' prefix stripped, else project_id, else None."""
    lk = _label_key(labels)
    if isinstance(record_id, str) and record_id:
        return lk, record_id.split("#", 1)[-1]
    if isinstance(project_id, str) and project_id:
        return lk, project_id
    return lk, None


def canonical_value(v: Any) -> Any:
    """The rule that makes the two engines' values equal (ENC-TSK-T85-0R): bool stays bool; a number that is integral is the int (1 and 1.0
    are one value) and any other number is the float rounded to 12 significant digits; a string is exact; a list is element by element in
    order; null is the same as absent (FalkorDB keeps a null key, Neo4j drops it); a vector is compared as float32 (vector_digest):
    FalkorDB stores float32, Neo4j's export holds doubles, so both sides are rounded to float32 first."""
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


def vector_digest(vec: List[float]) -> str:
    """sha256 over the vector as float32 (little endian): FalkorDB stores vecf32, Neo4j's export holds doubles, so both are rounded to
    float32 before they are compared. Two FalkorDB exports of one graph give the same digest exactly; a FalkorDB export against a Neo4j
    export is equal at float32 precision (and says so in the evidence)."""
    import hashlib
    import struct

    h = hashlib.sha256()
    h.update(struct.pack("<%df" % len(vec), *[float(x) for x in vec]))
    return h.hexdigest()


# Properties the comparison LEAVES OUT, named in its evidence (ENC-TSK-T85-0T): Neo4j's nightly flow-weight refresh rewrites them and nothing
# replays that to the second engine (graph_query_api/flow_weight_refresh.py:161/:295/:359, ENC-TSK-T85-0K), so from the first night of dual-write
# they differ on nearly every weighted edge and the refresh meta node, and would hide real differences in the main digest. They are not
# ignored: compare_graphs counts them apart, and in strict mode (the default) any difference is red, which is the check of a fresh load
# against the export it was loaded from; the nightly comparison during dual-write passes info explicitly (counted, not deciding).
# Nodes that exist on Neo4j only, by design (ENC-TSK-T87-0H, the hub's word): refresh_projection (graph_query_api/lambda_function.py) writes the
# GdsProjectionMeta marker to Neo4j and never replays it. They are counted apart, with this reason, and never make a comparison differ. The
# flow-weight refresh watermark is a GdsProjectionMeta node named flow_weight_refresh (graph_query_api/flow_weight_refresh.py): the whole
# GdsProjectionMeta label is left out of the comparison by this table; only the refresh properties below are left out of other nodes.
COMPARE_NEO4J_ONLY_LABELS = {
    "GdsProjectionMeta": "written by refresh_projection on Neo4j only (the GDS projection marker), never replayed to FalkorDB",
}

COMPARE_LEFT_OUT_PROPERTIES = {
    "flow_weight": "rewritten nightly by Neo4j's flow-weight refresh, not replayed (ENC-TSK-T85-0K)",
    "last_watermark_epoch_ms": "the refresh watermark of the flow_weight_refresh marker (GdsProjectionMeta), same cause",
    "last_refresh": "the refresh timestamp of the flow_weight_refresh marker (GdsProjectionMeta), same cause",
    "flow_cycle": "the refresh-cycle stamp FalkorDB's own flow-weight refresh writes; Neo4j never has it (ENC-TSK-V40-0C)",
}


FLOW_MODES = ("strict", "info")
FLOW_EVIDENCE_MAX = 20     # differing flow weights and repeated edges listed in the evidence (values and types only, no record ids or titles)


class FlowCounter(collections.Counter):
    """The flow-property entries of one side, plus the RAW value (repr, 17 digits) of every flow_weight entry: the counter key holds the value
    canonicalised to 12 digits, which hides what the engine actually returned."""

    def __init__(self, *a: Any, **k: Any) -> None:
        super().__init__(*a, **k)
        self.raw: Dict[Tuple[str, str, str], List[str]] = collections.defaultdict(list)


def _within_tolerance(a: Optional[float], b: Optional[float]) -> bool:
    """Two flow weights are the same value when they differ by no more than FLOW_TOLERANCE relative (the tolerance of the write), so a value that
    one engine returns with fewer digits than the other holds is not a difference. A real change (1e-9 relative, 1e-3 relative) stays one."""
    if a is None or b is None:
        return False
    return abs(a - b) <= FLOW_TOLERANCE * max(abs(a), abs(b))


def _raw_numbers(key: Tuple[str, str, str], n: int, raw: Optional[Dict[Tuple[str, str, str], List[str]]]) -> List[float]:
    """The n numbers of one flow_weight entry: the RAW values the engine returned when the counter kept them (the canonical json is rounded to 12
    digits, which can add up to 5e-12 of relative error to each side), else the canonical value."""
    out: List[float] = []
    for i in range(n):
        try:
            out.append(float((raw or {}).get(key, [])[i]))
        except (IndexError, TypeError, ValueError):
            out.append(float(json.loads(key[2])))
    return out


def _tolerance_match(only_e: "collections.Counter", only_f: "collections.Counter", raw_e: Optional[Dict[Tuple[str, str, str], List[str]]] = None,
                     raw_f: Optional[Dict[Tuple[str, str, str], List[str]]] = None) -> Tuple["collections.Counter", "collections.Counter", int]:
    """Of the flow_weight entries that are on one side only (by their 12-digit canonical value), remove the pairs of the same edge whose values are
    within the tolerance (sorted order, as the ratio pairs them). Returns the remaining entries and how many pairs were equal only by tolerance."""
    by_e: Dict[str, List[Tuple[float, Tuple[str, str, str]]]] = collections.defaultdict(list)
    by_f: Dict[str, List[Tuple[float, Tuple[str, str, str]]]] = collections.defaultdict(list)
    for src, dst, raw in ((only_e, by_e, raw_e), (only_f, by_f, raw_f)):
        for key, n in src.items():
            if key[1] != "flow_weight" or not key[0].startswith("R|"):
                continue
            try:
                nums = _raw_numbers(key, n, raw)
            except (TypeError, ValueError):
                continue
            dst[key[0]].extend((num, key) for num in nums)
    rem_e, rem_f, matched = collections.Counter(only_e), collections.Counter(only_f), 0
    for entity in set(by_e) & set(by_f):
        for (en, ek), (fn_, fk_) in zip(sorted(by_e[entity]), sorted(by_f[entity])):
            if _within_tolerance(en, fn_):
                rem_e[ek] -= 1
                rem_f[fk_] -= 1
                matched += 1
    return +rem_e, +rem_f, matched


def _rel_diff(old: Optional[float], new: Optional[float]) -> Optional[float]:
    """|old - new| / |new| (relative to the export's value), None when it cannot be told."""
    if old is None or new is None or new == 0:
        return None
    return abs(old - new) / abs(new)


def _flow_entries(entity: str, props: Optional[Dict[str, Any]], into: "collections.Counter") -> None:
    """The properties left out of the digest, counted on their own: one (entity, property, value) entry each, per side."""
    for k in COMPARE_LEFT_OUT_PROPERTIES:
        v = (props or {}).get(k)
        if v is not None:
            key = (entity, k, json.dumps(canonical_value(v), sort_keys=True, default=str))
            into[key] += 1
            if k == "flow_weight" and isinstance(into, FlowCounter):
                into.raw[key].append(repr(v))


def _flow_summary(ex: "collections.Counter", fk: "collections.Counter", mode: str) -> Dict[str, Any]:
    """Per left-out property: how many entities differ (present on one side only, or with another value). strict (the default): any
    difference makes the comparison red (a load against the export it was loaded from must read 0); info: the count is printed and does
    not decide (the nightly comparison during dual-write, where Neo4j's refresh rewrites them)."""
    out: Dict[str, Any] = {}
    for prop, why in COMPARE_LEFT_OUT_PROPERTIES.items():
        e = collections.Counter({k: n for k, n in ex.items() if k[1] == prop})
        f = collections.Counter({k: n for k, n in fk.items() if k[1] == prop})
        by_tol = 0
        if prop == "flow_weight":
            # the same relative tolerance as the repair's write: a pair that differs only in the digits one engine returned is equal
            left_e, left_f, by_tol = _tolerance_match(e - f, f - e, getattr(ex, "raw", None), getattr(fk, "raw", None))
            only_e, only_f = sum(left_e.values()), sum(left_f.values())
        else:
            only_e, only_f = sum((e - f).values()), sum((f - e).values())
        out[prop] = {"export_only_or_other_value": only_e, "falkordb_only_or_other_value": only_f, "differing": max(only_e, only_f),
                     "equal_by_tolerance_only": by_tol,
                     "export_with_property": sum(e.values()), "falkordb_with_property": sum(f.values()), "why_it_can_differ": why}
    return {"mode": mode, "decides": mode == "strict", "per_property": out, "flow_weight_ratio": flow_weight_ratio(ex, fk),
            "ok": all(v["differing"] == 0 for v in out.values()) if mode == "strict" else True}


# ENC-TSK-T87-0M: the ratio FalkorDB / export of each flow_weight that differs, as a small histogram per edge type. Information only: it never
# changes ok or passed. The delivery note expects about 1.25 (mu 0.2), unproven: the bin that holds it is named, the data decides.
FLOW_RATIO_BINS = ((0.5, "below_0.5"), (0.9, "0.5_to_0.9"), (1.1, "0.9_to_1.1"), (1.2, "1.1_to_1.2"), (1.3, "1.2_to_1.3_expected_1.25"),
                   (1.5, "1.3_to_1.5"), (2.0, "1.5_to_2"), (float("inf"), "2_and_above"))


def _ratio_bin(ratio: float) -> str:
    for upper, name in FLOW_RATIO_BINS:
        if ratio < upper:
            return name
    return FLOW_RATIO_BINS[-1][1]


def _flow_values_by_entity(counter: "collections.Counter") -> Dict[str, List[Tuple[str, Any]]]:
    """Relationship entities only ('R|type|...'): entity -> its flow_weight values as (canonical json, number), sorted (a repeated edge keeps every value)."""
    out: Dict[str, List[Tuple[str, Any]]] = collections.defaultdict(list)
    for (entity, prop, value), n in counter.items():
        if prop != "flow_weight" or not entity.startswith("R|"):
            continue
        try:
            nums: List[Optional[float]] = list(_raw_numbers((entity, prop, value), n, getattr(counter, "raw", None)))
        except (TypeError, ValueError):
            nums = [None] * n
        out[entity].extend((value, num) for num in nums)
    return {k: sorted(v, key=lambda t: (t[1] is None, t[1] if t[1] is not None else 0.0, t[0])) for k, v in out.items()}


def _raw_of(counter: "collections.Counter", entity: str, value: Tuple[str, Any]) -> str:
    """The raw repr of one flow_weight value as the engine returned it (value[1] is the raw number when the counter keeps raw values); the
    canonical json itself otherwise."""
    if getattr(counter, "raw", None) and value[1] is not None:
        return repr(value[1])
    return value[0]


def flow_weight_ratio(ex: "collections.Counter", fk: "collections.Counter") -> Dict[str, Any]:
    """Per edge type: edges with flow_weight on each side, edges with it on both, equal, differing (with the ratio FalkorDB/export in bins),
    and edges that carry it on one side only. A repeated edge (same type and ends) is paired in sorted value order."""
    e_by, f_by = _flow_values_by_entity(ex), _flow_values_by_entity(fk)
    per_type: Dict[str, Dict[str, Any]] = {}
    differing: List[Dict[str, Any]] = []     # the differing pairs (values at 17 digits, as the engines returned them), the first FLOW_EVIDENCE_MAX are printed
    repeated: List[Dict[str, Any]] = []      # edges repeated between the same two nodes, with every value of both sides

    def row(t: str) -> Dict[str, Any]:
        return per_type.setdefault(t, {"export_with_property": 0, "falkordb_with_property": 0, "both": 0, "equal": 0, "differing": 0,
                                       "export_only": 0, "falkordb_only": 0, "ratio_unavailable": 0, "equal_by_tolerance_only": 0,
                                       "ratio_bins": {name: 0 for _u, name in FLOW_RATIO_BINS}})
    for entity in sorted(set(e_by) | set(f_by)):
        t = entity.split("|", 2)[1]
        r = row(t)
        ev, fv = e_by.get(entity, []), f_by.get(entity, [])
        r["export_with_property"] += len(ev)
        r["falkordb_with_property"] += len(fv)
        pairs = min(len(ev), len(fv))
        r["export_only"] += len(ev) - pairs
        r["falkordb_only"] += len(fv) - pairs
        if len(ev) > 1 or len(fv) > 1:
            repeated.append({"edge_type": t, "export_values": [_raw_of(ex, entity, v) for v in ev], "falkordb_values": [_raw_of(fk, entity, v) for v in fv]})
        for (ej, en), (fj, fn_) in zip(ev, fv):
            r["both"] += 1
            if ej == fj:
                r["equal"] += 1
                continue
            if _within_tolerance(fn_, en):
                r["equal"] += 1
                r["equal_by_tolerance_only"] += 1
                continue
            r["differing"] += 1
            differing.append({"edge_type": t, "export_value": _raw_of(ex, entity, (ej, en)), "falkordb_value": _raw_of(fk, entity, (fj, fn_)),
                              "relative_difference": _rel_diff(fn_, en)})
            if en is None or fn_ is None or en <= 0:
                r["ratio_unavailable"] += 1
            else:
                r["ratio_bins"][_ratio_bin(fn_ / en)] += 1
    total: Dict[str, Any] = {k: sum(v[k] for v in per_type.values()) for k in
                             ("export_with_property", "falkordb_with_property", "both", "equal", "differing", "export_only", "falkordb_only", "ratio_unavailable",
                              "equal_by_tolerance_only")}
    total["ratio_bins"] = {name: sum(v["ratio_bins"][name] for v in per_type.values()) for _u, name in FLOW_RATIO_BINS}
    return {"information_only": True, "ratio": "FalkorDB value / export value, of the edges that carry flow_weight on both sides and differ",
            "bins": [name for _u, name in FLOW_RATIO_BINS], "per_edge_type": {k: per_type[k] for k in sorted(per_type)}, "all_edge_types": total,
            "differing_listed": differing[:FLOW_EVIDENCE_MAX], "differing_total": len(differing),
            "repeated_edges_listed": repeated[:FLOW_EVIDENCE_MAX], "repeated_edges_total": len(repeated),
            "listed_note": "values as repr (17 digits) of what each engine returned; edge type and values only, no record ids"}


def property_digest(props: Optional[Dict[str, Any]]) -> str:
    import hashlib

    out: Dict[str, Any] = {}
    for k, v in sorted((props or {}).items()):
        if v is None or k in COMPARE_LEFT_OUT_PROPERTIES:
            continue
        if _is_vector(v):
            out[k] = {"vector_float32": vector_digest(v), "dim": len(v)}
        elif k == "embedding":
            out[k] = "<vector>"  # not a list of numbers (an engine's own vector type): presence only
        else:
            out[k] = canonical_value(v)
    return hashlib.sha256(json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()


def _side_summary(ex: Dict[str, List[str]], fk: Dict[str, List[str]], ex_none: Dict[str, int], fk_none: Dict[str, int]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for name in sorted(set(ex) | set(fk) | set(ex_none) | set(fk_none)):
        e, f = collections.Counter(ex.get(name, [])), collections.Counter(fk.get(name, []))  # a multiset: a duplicate counts
        out[name] = {"export": sum(e.values()) + ex_none.get(name, 0), "falkordb": sum(f.values()) + fk_none.get(name, 0),
                     "missing": sum((e - f).values()), "extra": sum((f - e).values()),
                     "without_key": {"export": ex_none.get(name, 0), "falkordb": fk_none.get(name, 0)},
                     "sha256_export": _digest(ex.get(name, [])), "sha256_falkordb": _digest(fk.get(name, []))}
        if name in COMPARE_NEO4J_ONLY_LABELS:
            out[name]["expected_difference"] = {"reason": COMPARE_NEO4J_ONLY_LABELS[name], "export": out[name]["export"], "falkordb": out[name]["falkordb"]}
    return out


def _values_summary(ex: Dict[str, List[str]], fk: Dict[str, List[str]]) -> Dict[str, Any]:
    """Per label set or type: entries 'key|digest of its properties'; a node whose properties differ is one missing and one extra."""
    out: Dict[str, Any] = {}
    for name in sorted(set(ex) | set(fk)):
        e, f = collections.Counter(ex.get(name, [])), collections.Counter(fk.get(name, []))
        out[name] = {"missing": sum((e - f).values()), "extra": sum((f - e).values()),
                     "sha256_export": _digest(ex.get(name, [])), "sha256_falkordb": _digest(fk.get(name, []))}
    return out


def _side_ok(summary: Dict[str, Any]) -> bool:
    return all(v["export"] == v["falkordb"] and v["missing"] == 0 and v["extra"] == 0 and v["sha256_export"] == v["sha256_falkordb"]
               and v["without_key"]["export"] == v["without_key"]["falkordb"] for k, v in summary.items() if k not in COMPARE_NEO4J_ONLY_LABELS)


def _paged(fn: "GraphFunction", cypher: str, page: int, timing: Dict[str, Any], what: str) -> Iterable[Dict[str, Any]]:
    skip = 0
    while True:
        t0 = time.monotonic()
        rows = fn.query(cypher, {"skip": skip, "n": page})
        ms = int((time.monotonic() - t0) * 1000)
        timing["calls"] += 1
        timing["ms_total"] += ms
        timing["ms_max_call"] = max(timing["ms_max_call"], ms)
        timing.setdefault("by", {}).setdefault(what, 0)
        timing["by"][what] += 1
        yield from rows
        if len(rows) < page:
            return
        skip += page


COMPARE_NODE_PAGE = 250  # nodes come back WITH their properties (titles, descriptions, a 256-float vector): a smaller page keeps a response far under 6 MB


def compare_graphs(fn: "GraphFunction", s3: Any, bucket: str, prefix: str, run_id: str, page: int = COMPARE_PAGE,
                   node_page: int = COMPARE_NODE_PAGE, flow_weight_mode: str = "strict", run_ts: str = "") -> Dict[str, Any]:
    if flow_weight_mode not in FLOW_MODES:
        raise ValueError(f"flow_weight_mode must be one of {FLOW_MODES}")
    block, nodes_raw, rels_raw = read_export(s3, bucket, prefix, "gamma", run_ts)
    ex_flow: "collections.Counter" = FlowCounter()
    fk_flow: "collections.Counter" = FlowCounter()
    ex_keys: Dict[str, List[str]] = collections.defaultdict(list)
    ex_no_key: Dict[str, int] = collections.defaultdict(int)
    eid_key: Dict[str, Tuple[str, Optional[str]]] = {}
    ex_vals: Dict[str, List[str]] = collections.defaultdict(list)
    for row in _read_ndjson_gz(nodes_raw):
        eid, labels, props = _node_fields(row)
        lk, key = _node_key(labels, props.get("record_id"), props.get("project_id"))
        eid_key[eid] = (lk, key)
        if key is not None:
            ex_keys[lk].append(key)
            ex_vals[lk].append(f"{key}|{property_digest(props)}")
            _flow_entries(f"N|{lk}|{key}", props, ex_flow)
        else:
            ex_no_key[lk] += 1
    # a relationship is identified by (type, start label set and key, end label set and key); a repeat is a repeat
    ex_rels: Dict[str, List[str]] = collections.defaultdict(list)
    ex_rel_no_key: Dict[str, int] = collections.defaultdict(int)
    ex_rel_vals: Dict[str, List[str]] = collections.defaultdict(list)
    for row in _read_ndjson_gz(rels_raw):
        rtype, start, end, rprops = _rel_fields(row)
        (sl, sk), (el, ek) = eid_key.get(start, ("(missing node)", None)), eid_key.get(end, ("(missing node)", None))
        if sk is None or ek is None:
            ex_rel_no_key[rtype] += 1
        else:
            ex_rels[rtype].append(f"{sl}|{sk}|{el}|{ek}")
            ex_rel_vals[rtype].append(f"{sl}|{sk}|{el}|{ek}|{property_digest(rprops)}")
            _flow_entries(f"R|{rtype}|{sl}|{sk}|{el}|{ek}", rprops, ex_flow)

    timing: Dict[str, Any] = {"calls": 0, "ms_total": 0, "ms_max_call": 0, "page": page}
    fk_keys: Dict[str, List[str]] = collections.defaultdict(list)
    fk_no_key: Dict[str, int] = collections.defaultdict(int)
    fk_vals: Dict[str, List[str]] = collections.defaultdict(list)
    values_error: Optional[str] = None
    try:
        node_rows = list(_paged(fn, "MATCH (n) RETURN labels(n) AS l, n.record_id AS r, n.project_id AS p, properties(n) AS pr "
                                    "ORDER BY id(n) SKIP $skip LIMIT $n", node_page, timing, "nodes"))
    except Exception as exc:  # noqa: BLE001 - the engine cannot give properties: say so, never pass without the values
        values_error = f"{type(exc).__name__}: {str(exc)[:200]}"
        node_rows = list(_paged(fn, "MATCH (n) RETURN labels(n) AS l, n.record_id AS r, n.project_id AS p "
                                    "ORDER BY id(n) SKIP $skip LIMIT $n", page, timing, "nodes (keys only)"))
    for row in node_rows:
        lk, key = _node_key(row.get("l"), row.get("r"), row.get("p"))
        if key is not None:
            fk_keys[lk].append(key)
            if values_error is None:
                fk_vals[lk].append(f"{key}|{property_digest(row.get('pr'))}")
                _flow_entries(f"N|{lk}|{key}", row.get("pr"), fk_flow)
        else:
            fk_no_key[lk] += 1
    fk_rels: Dict[str, List[str]] = collections.defaultdict(list)
    fk_rel_no_key: Dict[str, int] = collections.defaultdict(int)
    fk_rel_vals: Dict[str, List[str]] = collections.defaultdict(list)
    rel_cypher = ("MATCH (a)-[r]->(b) RETURN type(r) AS t, labels(a) AS al, a.record_id AS ar, a.project_id AS ap, "
                  "labels(b) AS bl, b.record_id AS br, b.project_id AS bp, properties(r) AS pr ORDER BY id(r) SKIP $skip LIMIT $n")
    if values_error is not None:
        rel_cypher = rel_cypher.replace(", properties(r) AS pr", "")
    for row in _paged(fn, rel_cypher, page, timing, "relationships"):
        (sl, sk), (el, ek) = _node_key(row.get("al"), row.get("ar"), row.get("ap")), _node_key(row.get("bl"), row.get("br"), row.get("bp"))
        if sk is None or ek is None:
            fk_rel_no_key[row["t"]] += 1
        else:
            fk_rels[row["t"]].append(f"{sl}|{sk}|{el}|{ek}")
            if values_error is None:
                fk_rel_vals[row["t"]].append(f"{sl}|{sk}|{el}|{ek}|{property_digest(row.get('pr'))}")
                _flow_entries(f"R|{row['t']}|{sl}|{sk}|{el}|{ek}", row.get("pr"), fk_flow)

    per_label = _side_summary(ex_keys, fk_keys, ex_no_key, fk_no_key)
    per_type = _side_summary(ex_rels, fk_rels, ex_rel_no_key, fk_rel_no_key)
    values: Dict[str, Any] = {"rule": canonical_value.__doc__, "compared": values_error is None, "vector_precision": "float32",
                              "properties_left_out": dict(COMPARE_LEFT_OUT_PROPERTIES),
                              "vectors": "compared as float32 (each float rounded to float32, dimension kept); equal exactly between "
                                         "two FalkorDB exports, equal at float32 precision against a Neo4j export"}
    if values_error is None:
        values["per_label"] = _values_summary(ex_vals, fk_vals)
        values["per_type"] = _values_summary(ex_rel_vals, fk_rel_vals)
        values_ok = all(v["missing"] == 0 and v["extra"] == 0 and v["sha256_export"] == v["sha256_falkordb"]
                        for part in ("per_label", "per_type") for v in values[part].values())
    else:
        values["could_not_compare_values"] = values_error
        values_ok = False
    nodes_ok, rels_ok = _side_ok(per_label), _side_ok(per_type)
    flow = _flow_summary(ex_flow, fk_flow, flow_weight_mode) if values_error is None else {
        "mode": flow_weight_mode, "decides": flow_weight_mode == "strict", "could_not_compare": values_error, "ok": flow_weight_mode != "strict"}
    return {"command": "compare-graphs", "flow_properties": flow, "run_id": run_id, "graph": fn.graph, "run_prefix": block.get("run_prefix"),
            "export_integrity": block.get("integrity"), "export_latest": block.get("latest"),
            "per_label": per_label, "per_type": per_type, "values": values, "values_agree": values_ok, "timing": timing,
            "totals": {"nodes": {"export": sum(v["export"] for v in per_label.values()), "falkordb": sum(v["falkordb"] for v in per_label.values()),
                                 "missing": sum(v["missing"] for v in per_label.values()), "extra": sum(v["extra"] for v in per_label.values())},
                       "relationships": {"export": sum(v["export"] for v in per_type.values()), "falkordb": sum(v["falkordb"] for v in per_type.values()),
                                         "missing": sum(v["missing"] for v in per_type.values()), "extra": sum(v["extra"] for v in per_type.values())}},
            "nodes_agree": nodes_ok, "relationships_agree": rels_ok, "passed": bool(nodes_ok and rels_ok and values_ok and flow["ok"])}


# ------------------------------------------------------------------------------------------------
# V2 proof inside compare-graphs (ENC-TSK-T86-0A to 0D): on a rehearsal key (any key that is not the live key) compare-graphs also proves V2 from the
# SAME export it compares with, and emits it as its own evidence document (command compare-graphs, part "v2"). No new command, no new input.
# Failures are failures: the thresholds are fixed here and are never an argument.
#   1 hot-path query set: ids AND order equal to the reference computed from the export
#   2 vector top 10 of the 40 anchors (DOC-C4F5107E1651) against exact cosine over the export's vectors: mean overlap >= 0.9
#   3 keyword top 20 against keyword-reference.json (Neo4j's native fulltext lists, written beside the export): mean overlap >= 0.8, over records present and
#     unchanged in the export only, with at least V2_KEYWORD_MIN_ANCHORS anchors comparable
#   4 shortest paths of length 1 to 3 in both statement forms (the Neo4j form and the WITH-bound form), with timings per statement
#   5 edge-list export: its number of edges equals the relationships of the export; ranking never reads it
# ------------------------------------------------------------------------------------------------
LIVE_GRAPH_KEYS = ("enceladus",)  # the dual-write key (GRAPH_DUAL_WRITE_GRAPH on gamma); every other key is a rehearsal or scratch key
V2_VECTOR_TOP, V2_VECTOR_MIN = 10, 0.9
V2_KEYWORD_TOP, V2_KEYWORD_MIN = 20, 0.8
V2_KEYWORD_MIN_ANCHORS, V2_KEYWORD_MIN_KEPT = 32, 10   # fewer comparable records is 'too few comparable records', not a quality verdict
V2_PATH_LENGTHS = (1, 2, 3)
V2_PATH_PAIRS_PER_LENGTH = 10
V2_ANCHORS = ("MOD-TSK-122 DVP-TSK-671 INT-TSK-388 ENC-TSK-Q15 ENC-TSK-D32 ENC-TSK-009 ENC-TSK-546 ENC-TSK-Q14-0A "
              "ENC-TSK-378 ENC-TSK-A78 ENC-TSK-L19 INT-TSK-125 HFY-TSK-216 ENC-TSK-507 INT-TSK-131 ENC-TSK-P42 "
              "ENC-TSK-S43 DVP-TSK-626 DVP-TSK-807 HFY-TSK-398 DVP-TSK-848 ENC-TSK-R79 ENC-TSK-307 ENC-TSK-R22 "
              "MOD-TSK-083 DVP-TSK-482 FLY-TSK-008 GLC-TSK-131 ENC-TSK-206 ENC-TSK-N28 GLC-TSK-106 FIN-TSK-245 "
              "ENC-TSK-441 JAP-TSK-477 DVP-TSK-086 ENC-TSK-724 DVP-TSK-A52 FLY-TSK-060 DVP-TSK-020 DVP-TSK-631").split()
# ENC-TSK-T86 (V2 anchors on gamma; the same list as KEYWORD_ANCHORS_GAMMA of the neo4j_backup function, one test compares them): the anchors of the V2 proof ON GAMMA. The 40 production ids above exist on gamma only in part (17 of 40), so the floors of the vector and
# keyword parts (32 of 40) could never be reached there. This is the SAME derivation as the original set (DOC-C4F5107E1651), applied to the gamma tracker: tasks with status closed
# and a title over 15 characters, of the nine projects of KEYWORD_PROJECTS, sorted by record_id, shuffled with random.Random(1), the first 40. Read through the gamma connector
# (tracker.list per project, record_type task, status closed, page_size 100, all pages) on 2026-12-26 at about 06:38Z: 2271 candidates (closed tasks with a title over 15 characters; closed in all: enceladus 1494,
# devops 423, jobapps 163, mod 139, harrisonfamily 37, travel 14, intelligence 1, glamcocks 0, finance 0 closed). The embedding condition of the
# original was NOT checked at selection (the connector cannot read it): a record without a vector or text stays in and counts as not scored; none is swapped. Fixed before any score.
V2_ANCHORS_GAMMA = (
    "ENC-TSK-025", "DVP-TSK-345", "FLY-TSK-006", "ENC-TSK-A91", "DVP-TSK-042", "DVP-TSK-030", "ENC-TSK-H64", "ENC-TSK-137", "ENC-TSK-806",
    "ENC-TSK-126", "ENC-TSK-534", "DVP-TSK-321", "ENC-TSK-G23", "ENC-TSK-824", "ENC-TSK-E94", "MOD-TSK-209", "ENC-TSK-816", "ENC-TSK-144",
    "ENC-TSK-362", "ENC-TSK-B93", "ENC-TSK-F41", "ENC-TSK-263", "ENC-TSK-468", "ENC-TSK-425", "ENC-TSK-G20", "ENC-TSK-A36", "ENC-TSK-041",
    "JAP-TASK-296", "ENC-TSK-802", "MOD-TSK-097", "DVP-TSK-032", "ENC-TSK-140", "ENC-TSK-831", "ENC-TSK-C43", "ENC-TSK-C11", "ENC-TSK-E60",
    "ENC-TSK-009", "ENC-TSK-303", "JAP-TASK-328", "ENC-TSK-C39",
)
def is_live_key(graph: str) -> bool:
    return graph in LIVE_GRAPH_KEYS


def _export_model(nodes_raw: bytes, rels_raw: bytes) -> Dict[str, Any]:
    """The export as plain structures: nodes by key (record_id, else project_id) with labels and properties; edges as (type, start key, end key)."""
    nodes: Dict[str, Dict[str, Any]] = {}
    eid_key: Dict[str, str] = {}
    label_of: Dict[str, List[str]] = {}
    for row in _read_ndjson_gz(nodes_raw):
        eid, labels, props = _node_fields(row)
        _lk, key = _node_key(labels, props.get("record_id"), props.get("project_id"))
        if key is None:
            continue
        eid_key[eid] = key
        nodes[key] = {"labels": labels, "props": props}
        label_of[key] = labels
    edges: List[Tuple[str, str, str]] = []
    dropped = 0
    for row in _read_ndjson_gz(rels_raw):
        rtype, start, end, _p = _rel_fields(row)
        if start in eid_key and end in eid_key:
            edges.append((rtype, eid_key[start], eid_key[end]))
        else:
            dropped += 1
    return {"nodes": nodes, "edges": edges, "edges_without_loadable_end": dropped}


def _timing_summary(ms: List[float]) -> Dict[str, Any]:
    s = sorted(ms)
    return {"calls": len(s), "ms_total": round(sum(s), 1), "ms_p50": round(s[len(s) // 2], 1) if s else None, "ms_max": round(s[-1], 1) if s else None}


def _timed(fn: "GraphFunction", cypher: str, params: Dict[str, Any], sink: List[float]) -> List[Dict[str, Any]]:
    t0 = time.perf_counter()
    try:
        return fn.query(cypher, params)
    finally:
        sink.append((time.perf_counter() - t0) * 1000.0)


# --- 1 hot-path query set ---------------------------------------------------------------------------------------------------------
# The statements the graph functions serve on user requests (the lead's definition for this gate): R01 R02 R03 R04 R13 R14 R15 R16 R17 R19 R20 R21 R23 R24
# R25 R26, bound as read_compare_canon binds them, plus the helpers R62 and R63 that decide R26 and R02 under the canon rules. They run on the rehearsal
# key (FalkorDB, through the same code as the read-compare command) and are compared, by the canon's rules, with the answers of a plain-Python evaluator
# over the rows of THE SAME export (v2_export_evaluator.py): Neo4j no longer holds the older nights. A statement the evaluator cannot answer from an
# export is listed as not covered and is never counted as passed. The evaluator proves itself against the Neo4j digest of the same night.
HOT_PATH_OK = ("equal", "expected_difference")


def _evaluator_module() -> Any:
    import importlib.util

    if "v2_export_evaluator" in sys.modules:
        return sys.modules["v2_export_evaluator"]
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "v2_export_evaluator.py")
    spec = importlib.util.spec_from_file_location("v2_export_evaluator", path)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    sys.modules["v2_export_evaluator"] = mod
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def export_evaluator_graph(nodes_raw: bytes, rels_raw: bytes) -> Any:
    mod = _evaluator_module()
    nodes = [_node_fields(r) for r in _read_ndjson_gz(nodes_raw)]
    rels = []
    for row in _read_ndjson_gz(rels_raw):
        t, s, e, p = _rel_fields(row)
        rels.append((t, s, e, p))
    return mod.ExportGraph(nodes, rels)


def _hot_verdict(canon: Any, rule: str, ref: Dict[str, Any], other: Dict[str, Any]) -> Dict[str, Any]:
    if other.get("too_large") or other.get("capped") or ref.get("capped"):
        return {"result": "fails_cap_or_size", "n_reference": ref["n"], "n_other": other["n"]}
    if other.get("error"):
        return {"result": "falkordb_refused_a_run_statement", "n_reference": ref["n"], "n_other": 0, "error": other["error"][:200]}
    out = canon.compare_statement(rule, ref, other)
    return {"result": out["result"], "n_reference": out["n_neo4j"], "n_other": out["n_falkordb"], "differing": out.get("differing", [])[:10],
            **({"missing_in_falkordb": out["missing_in_falkordb"], "extra_in_falkordb": out["extra_in_falkordb"]} if "missing_in_falkordb" in out else {})}


def _maxrss_mb() -> float:
    """The process's peak resident memory in MB (ru_maxrss is bytes on macOS and kilobytes on Linux)."""
    import resource

    v = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return round(v / (1024.0 * 1024.0 if sys.platform == "darwin" else 1024.0), 1)


def hot_path_set_check(fn: Optional["GraphFunction"], graph: Any, falkordb_docs: Optional[Callable[[List[str]], Dict[str, Dict[str, Any]]]] = None,
                       neo4j_statements: Optional[Dict[str, Any]] = None, neo4j_meta: Optional[Dict[str, Any]] = None,
                       proof_graph: Optional[Callable[[], Any]] = None, proof_info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """``graph`` is the evaluator graph of the export under test, or a function that builds it (then it is freed before the proof export's graph is built).
    ENC-TSK-T86: when the export under test is not the digest's own night, ``proof_graph`` builds the evaluator graph of the Neo4j export that lies next after the
    digest's event time, the evaluator runs over THAT against the digest, and this is the evaluator_proof; the comparison of the tested export stays as it is.
    ``proof_info`` names the proof export (or says why there is none: then the evaluator is not proven and passed is false)."""
    canon, mod, listed = _canon_module(), _evaluator_module(), read_statements()
    ids = list(mod.HOT_PATH_IDS) + list(mod.HELPER_IDS)
    if callable(graph):
        graph = graph()
    ev = mod.Evaluator(graph, listed)
    t0 = time.perf_counter()
    ref = mod.evaluate_statements(ev, listed, canon, ids)
    mixed = {k: len(v) for k, v in ev.mixed_pairs.items()}
    ref_ms = int((time.perf_counter() - t0) * 1000)
    proof_ref, proof_run = ref, (proof_info if proof_info is not None else {})
    if proof_graph is not None:
        # free the first model before the second one is built: only the digests of the evaluator's answers (ref) are kept
        del ev, graph
        gc.collect()
        proof_run["maxrss_mb_before_proof_model"] = _maxrss_mb()
        t1 = time.perf_counter()
        pg = proof_graph()
        proof_ev = mod.Evaluator(pg, listed)
        proof_ref = mod.evaluate_statements(proof_ev, listed, canon, ids)
        del proof_ev, pg
        gc.collect()
        proof_run["seconds"] = round(time.perf_counter() - t1, 1)
        proof_run["maxrss_mb_after_proof_model"] = _maxrss_mb()
    covered = [i for i in ids if "not_covered" not in ref[i]]
    if falkordb_docs is None:
        health = fn._invoke({"op": "health"}) if fn is not None else {}
        cap = (health.get("config") or {}).get("RESULTSET_SIZE")
        row_cap = cap if isinstance(cap, int) and cap > 0 else None
        falkordb_docs = lambda want: _falkordb_side(fn, canon, listed, want, row_cap)  # noqa: E731
    fal = falkordb_docs(covered)
    per: List[Dict[str, Any]] = []
    for i in covered:
        rule = canon.rule_of(listed[i])
        v = _hot_verdict(canon, rule, ref[i], fal[i])
        per.append({"id": i, "rule": rule, "result": v.pop("result"), "reference_rows": v.pop("n_reference"), "falkordb_rows": v.pop("n_other"),
                    "ms": fal[i].get("ms"), **v, **({"note": "possible cause: flow_weight, see ENC-TSK-T85-0K"} if i in canon.FLOW_WEIGHT_NOTE_IDS else {})})
    not_covered = [{"id": i, "reason": ref[i]["not_covered"]} for i in ids if "not_covered" in ref[i]]
    bad = [p["id"] for p in per if p["result"] not in HOT_PATH_OK]
    proof: Dict[str, Any] = {"proven": False, "reason": "no Neo4j digest was read (the evaluator is not proven by this run)"}
    if neo4j_statements is not None:
        rows, stale = [], []
        for i in covered:
            n = neo4j_statements.get(i)
            if n is None or n.get("text_sha256") != canon.statement_text_sha256(listed[i]["statement"]):
                stale.append(i)
                continue
            out = canon.compare_statement(canon.rule_of(listed[i]), n, proof_ref[i])
            rows.append({"id": i, "result": out["result"], "digest_rows": out["n_neo4j"], "evaluator_rows": out["n_falkordb"],
                         "differing": out.get("differing", [])[:10]})
        wrong = [r["id"] for r in rows if r["result"] not in HOT_PATH_OK]
        proof = {"proven": bool(rows) and not wrong and not stale and not proof_run.get("unavailable"), "digest": neo4j_meta or {}, "statements": rows, "differing": wrong,
                 "not_comparable_text_or_missing": stale, "proof_export": proof_run or {"same_export_as_the_test": True},
                 "note": "the digest is of one night and the export of one run; a record written between them can show as a difference"}
        if proof_run.get("unavailable"):
            proof["reason"] = "no proof export: " + str(proof_run["unavailable"])
    agrees = bool(covered) and not bad
    status = "passed" if agrees and proof["proven"] else ("agrees, evaluator not proven here" if agrees else "differs")
    return {"statement_ids": ids, "covered": covered, "not_covered": not_covered, "covers": f"{len(covered)} of {len(ids)}", "statements": per,
            "differing": bad, "evaluator_ms": ref_ms, "evaluator_proof": proof, "hot_path_status": status,
            "mixed_shortest_path_pairs": dict(mixed, note="pairs of R03/R16 whose unrestricted shortest path runs through a Project node while the path that avoids Project nodes is longer "
                                              "or absent. Both engines search the shortest path that avoids Project nodes and the evaluator does the same (corrected against Neo4j's own digest, "
                                              "ENC-TSK-T86); the count is informative only and no rule or limit is widened for it."),
            "note": ("passed means: nothing differs AND the evaluator proved itself in THIS run against the Neo4j digest. The proof runs the evaluator over the Neo4j "
                     "export that lies next after the digest's event time (at most 2 hours after it), also when the export under test is an older or later one "
                     "(evaluator_proof.proof_export names it, with its sha256 checks, the seconds it took and the runner's memory). No such export, or a "
                     "difference in the proof, means not proven and passed false."),
            "passed": status == "passed"}


# --- 2 vector top 10 -------------------------------------------------------------------------------------------------------------
def _unit_vectors(model: Dict[str, Any], label: str, dim: int) -> Dict[str, Any]:
    """Every vector of the label as a unit vector in a compact double array, each norm computed once (cached on the model)."""
    import math
    from array import array

    cache = model.setdefault("_unit_vectors", {})
    if (label, dim) not in cache:
        out: Dict[str, Any] = {}
        for key, n in model["nodes"].items():
            v = n["props"].get("embedding")
            if label in n["labels"] and _is_vector(v) and len(v) == dim:
                norm = math.sqrt(sum(x * x for x in v))
                if norm:
                    out[key] = array("d", [x / norm for x in v])
        cache[(label, dim)] = out
    return cache[(label, dim)]


def exact_vector_top(model: Dict[str, Any], anchor: str, label: str, k: int) -> List[str]:
    """The k nearest by exact cosine among the export's nodes of the same label, the anchor removed, ties by record id."""
    import heapq
    from operator import mul

    vec = (model["nodes"][anchor]["props"]).get("embedding")
    if not _is_vector(vec):
        return []
    units = _unit_vectors(model, label, len(vec))
    u = units.get(anchor)
    if u is None:
        return []
    scored = ((-sum(map(mul, u, w)), key) for key, w in units.items() if key != anchor)
    return [key for _s, key in heapq.nsmallest(k, scored)]


def vector_top_check(fn: "GraphFunction", model: Dict[str, Any], anchors: List[str], index_labels: List[str]) -> Dict[str, Any]:
    ms: List[float] = []
    per: Dict[str, Any] = {}
    not_scored: List[Dict[str, str]] = []
    for a in anchors:
        n = model["nodes"].get(a)
        if n is None:
            not_scored.append({"anchor": a, "why": "not in the export"})
            continue
        label = next((l for l in n["labels"] if l in index_labels), None)
        if label is None or not _is_vector(n["props"].get("embedding")):
            not_scored.append({"anchor": a, "why": "no label with a vector index, or no vector in the export"})
            continue
        cypher = (f"MATCH (m:{_ident(label)} {{record_id: $rid}}) CALL db.idx.vector.queryNodes('{label}', 'embedding', {V2_VECTOR_TOP + 1}, m.embedding) "
                  "YIELD node, score RETURN node.record_id AS id, score ORDER BY score ASC, id ASC")
        rows = _timed(fn, cypher, {"rid": a}, ms)
        got = [r["id"] for r in rows if r.get("id") and r["id"] != a][:V2_VECTOR_TOP]
        ref = exact_vector_top(model, a, label, V2_VECTOR_TOP)
        per[a] = {"label": label, "overlap": (len(set(got) & set(ref)) / len(ref)) if ref else None, "engine_returned": len(got), "reference": len(ref)}
    vals = [v["overlap"] for v in per.values() if v["overlap"] is not None]
    mean = sum(vals) / len(vals) if vals else None
    return {"top": V2_VECTOR_TOP, "threshold_mean_overlap": V2_VECTOR_MIN, "anchors_scored": len(vals), "not_scored": not_scored,
            "mean_overlap": round(mean, 4) if mean is not None else None, "min_overlap": round(min(vals), 4) if vals else None,
            "anchors_below_threshold": sorted(a for a, v in per.items() if v["overlap"] is not None and v["overlap"] < V2_VECTOR_MIN),
            "per_anchor": per, "timing": _timing_summary(ms),
            "passed": bool(vals) and not not_scored and mean >= V2_VECTOR_MIN}


# --- 3 keyword top 20 ------------------------------------------------------------------------------------------------------------
# The reference is Neo4j's native fulltext top 20 for the 40 anchors, written by the gamma export as keyword-reference.json beside its other files:
# {"export_run_ts", "as_of": ISO, "index": name, "top": 21, "anchors": {anchor: {"query" (Lucene, not used), "text" (plain, used), "project_id", "updated_at", "results": [{"record_id", "score", "updated_at"}], "error"?}}}
# (top 21: the anchor is not removed in the file, so 20 remain after it is dropped here; an entry with "error" is skipped and counted).
# Ours is the in-process scorer (keyword_scorer.py, ENC-TSK-T83-0I) over the rows of the export being compared. Counted only over records present in
# the export AND unchanged (same updated_at in the reference and in the export; when the reference has no updated_at the weaker rule "not updated after
# as_of" is used and the evidence says so). Anchors and records that drop out are counted. No file means red.
KEYWORD_REFERENCE_NAME = "keyword-reference.json"


def find_keyword_reference(s3: Any, bucket: str, prefix: str, block: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    return _find_reference_file(s3, bucket, prefix, block, KEYWORD_REFERENCE_NAME, ("keyword_reference", "keyword-reference"), "keyword", "anchors")


def _find_reference_file(s3: Any, bucket: str, prefix: str, block: Dict[str, Any], file_name: str, manifest_names: Tuple[str, ...], what: str,
                         map_key: str = "anchors") -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """The reference beside the export being compared; else beside the latest run (an older export is compared with the newest reference)."""
    tried: List[Dict[str, Any]] = []
    keys: List[Tuple[str, str]] = []
    files = (block.get("manifest") or {}).get("files") or {}
    for name in manifest_names:
        if isinstance(files.get(name), dict) and files[name].get("key"):
            keys.append(("beside the export (manifest.files)", files[name]["key"]))
    nodes_key = (files.get("nodes") or {}).get("key") or ""
    if "/" in nodes_key:
        keys.append(("beside the export", nodes_key.rsplit("/", 1)[0] + "/" + file_name))
    try:
        latest = json.loads(s3.get_object(Bucket=bucket, Key=prefix + "latest.json")["Body"].read())
        if "/" in str(latest.get("manifest_key") or ""):
            keys.append(("beside the latest export", latest["manifest_key"].rsplit("/", 1)[0] + "/" + file_name))
    except Exception as exc:  # noqa: BLE001
        tried.append({"where": "latest.json", "error": type(exc).__name__})
    for where, key in keys:
        try:
            doc = json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
        except Exception as exc:  # noqa: BLE001
            tried.append({"where": where, "error": type(exc).__name__})
            continue
        if isinstance(doc, dict) and isinstance(doc.get(map_key), dict):
            same = bool(nodes_key) and "/" in nodes_key and key.rsplit("/", 1)[0] == nodes_key.rsplit("/", 1)[0]
            return doc, {"found": where, "key": key, "as_of": doc.get("as_of"), "index": doc.get("index"), "same_export": same}
        tried.append({"where": where, "error": f"not a {what} reference (no {map_key} map)"})
    return None, {"found": None, "tried": tried}


# ENC-TSK-T87-0Q criterion 3: Neo4j's own vector index top 25 (vector-reference.json, written by the gamma Neo4j export beside keyword-reference.json) against the
# exact top 25 from the export's vectors. Informative, read only, no vector and no title in the result; never decides passed.
VECTOR_REFERENCE_NAME = "vector-reference.json"
VECTOR_REFERENCE_TOP = 25


def find_vector_reference(s3: Any, bucket: str, prefix: str, block: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    return _find_reference_file(s3, bucket, prefix, block, VECTOR_REFERENCE_NAME, ("vector_reference", "vector-reference"), "vector", "nodes")


VECTOR_REFERENCE_FULL_AT = 24     # a node whose exact list holds at least this many neighbours at the threshold is 'full' (a list of 25 may have lost one place to the node itself)


def _vector_class(exact: List[Tuple[str, float]]) -> str:
    n = sum(1 for _r, sc in exact if sc >= VECTOR_TOPK_THRESHOLD)
    return "full" if n >= VECTOR_REFERENCE_FULL_AT else ("partial" if n > 0 else "none")


def _cut_first_fast(nodes: List[Tuple[int, str, Any, Any, List[float]]], q: List[float], k: int, project_id: str, drop_rid: str) -> List[Tuple[str, float]]:
    """reference_cut_first's rule (the exact nearest k over ALL nodes of the label, cut first, then project, superseded and self filters; equal scores by
    position), without a threshold, on a heap and ``map`` instead of a generator per pair."""
    import heapq
    from operator import mul

    top = heapq.nsmallest(k, ((-(1.0 + sum(map(mul, q, u))) / 2.0, pos, rid, pid, sup) for pos, rid, pid, sup, u in nodes))
    return [(rid, -ns) for ns, _pos, rid, pid, sup in top if pid == project_id and sup is None and rid != drop_rid]


def _engine_block(items: List[Tuple[str, List[Tuple[str, float]], List[Tuple[str, float]]]], component: Optional[set], top: int
                  ) -> Tuple[Dict[str, Any], Dict[str, Any], List[str], Dict[str, Dict[str, int]]]:
    """(rid, exact list, one engine's list) per node -> per class and total numbers of _list_stats, the nodes with a beyond difference, and the sums inside
    and outside the largest component. The lowest score of each list is the lowest over the nodes of the group."""
    keys = ("exact_n", "index_n", "common", "missing_ties", "extra_ties")
    agg: Dict[str, Dict[str, Any]] = {c: {"nodes": 0, "exact_n": 0, "index_n": 0, "common": 0, "missing_ties": 0, "missing_beyond": 0, "extra_ties": 0, "extra_beyond": 0,
                                          "max_score_diff": 0.0, "lowest_score_exact": None, "lowest_score_index": None, "shares": []} for c in ("full", "partial", "none")}
    side: Dict[str, Dict[str, int]] = {w: {"nodes": 0, "missing_beyond": 0, "extra_beyond": 0, "missing_ties": 0, "extra_ties": 0, "common": 0, "exact_n": 0}
                                       for w in ("inside", "outside")}
    beyond_nodes: List[str] = []
    for rid, exact, other in items:
        st = _list_stats(exact, other, None, top)
        a = agg[_vector_class(exact)]
        a["nodes"] += 1
        for key in keys:
            a[key] += st[key]
        a["missing_beyond"] += st["missing_beyond_ties"]
        a["extra_beyond"] += st["extra_beyond_ties"]
        a["max_score_diff"] = max(a["max_score_diff"], st["max_score_diff"] or 0.0)
        for name, src in (("lowest_score_exact", "lowest_exact"), ("lowest_score_index", "lowest_index")):
            if st[src] is not None:
                a[name] = st[src] if a[name] is None else min(a[name], st[src])
        if st["share_found"] is not None:
            a["shares"].append(st["share_found"])
        if (st["missing_beyond_ties"] or st["extra_beyond_ties"]) and len(beyond_nodes) < 20:
            beyond_nodes.append(rid)
        if component is not None:
            sd = side["inside" if rid in component else "outside"]
            sd["nodes"] += 1
            sd["missing_beyond"] += st["missing_beyond_ties"]
            sd["extra_beyond"] += st["extra_beyond_ties"]
            sd["missing_ties"] += st["missing_ties"]
            sd["extra_ties"] += st["extra_ties"]
            sd["common"] += st["common"]
            sd["exact_n"] += st["exact_n"]
    total: Dict[str, Any] = {"nodes": 0, "exact_n": 0, "index_n": 0, "common": 0, "missing_ties": 0, "missing_beyond": 0, "extra_ties": 0, "extra_beyond": 0, "max_score_diff": 0.0}
    classes: Dict[str, Any] = {}
    for c, a in agg.items():
        shares = a.pop("shares")
        classes[c] = dict(a, mean_share_found=round(sum(shares) / len(shares), 4) if shares else None, max_score_diff=round(a["max_score_diff"], 6))
        for key in total:
            total[key] = max(total[key], a[key]) if key == "max_score_diff" else total[key] + a[key]
    total["max_score_diff"] = round(total["max_score_diff"], 6)
    return classes, total, beyond_nodes, side


def _read_only_rows(fn: Any, cypher: str, params: Dict[str, Any]) -> List[Dict[str, Any]]:
    body = fn._invoke({"op": "query", "graph": fn.graph, "cypher": cypher, "params": params, "read_only": True})
    if not isinstance(body, dict) or "rows" not in body:
        raise RuntimeError("unexpected reply of op query: %s" % str(body)[:120])
    cols = [h[1] if isinstance(h, (list, tuple)) and len(h) > 1 else h for h in body.get("header") or []]
    return [dict(zip(cols, row)) for row in body["rows"]]


FALKOR_INDEX_BUDGET_S = 60.0


def falkordb_index_lists(fn: Any, label: str, rids: List[str], project_id: str = "enceladus", asked: int = 145, kept: int = 25, budget_s: float = FALKOR_INDEX_BUDGET_S,
                         clock: Callable[[], float] = time.monotonic) -> Tuple[Dict[str, List[Tuple[str, float]]], Dict[str, Any]]:
    """FalkorDB's own vector index list for each node, with the reader's rule (read only): the index asked for ``asked`` candidates, the filters (other node, same
    project, not superseded), the first ``kept`` by score. A time budget for the whole read: nodes not reached are counted, never silently dropped."""
    lab = _ident(label).strip("`")
    text = VECTOR_TOPK_INDEX_READ.format(label=lab)
    lists: Dict[str, List[Tuple[str, float]]] = {}
    errors: List[Dict[str, str]] = []
    left_out = 0
    t0 = clock()
    for rid in rids:
        if clock() - t0 > budget_s:
            left_out += 1
            continue
        try:
            rows = _read_only_rows(fn, text, {"rid": rid, "pid": project_id, "fetch": asked})
            lists[rid] = sorted(((r["b"], float(r["s"])) for r in rows), key=lambda t: (-t[1], t[0]))[:kept]
        except Exception as exc:  # noqa: BLE001 - recorded per node
            errors.append({"node": rid, "error": f"{type(exc).__name__}: {str(exc)[:120]}"})
    return lists, {"asked": asked, "kept": kept, "nodes_read": len(lists), "left_out_by_budget": left_out, "budget_s": budget_s, "with_error": len(errors),
                   "errors": errors[:10], "ms_total": round((clock() - t0) * 1000.0, 1)}


def vector_reference_check(label_nodes: List[Tuple[int, str, Any, Any, List[float]]], reference: Optional[Dict[str, Any]], where: Optional[Dict[str, Any]] = None,
                           project_id: str = "enceladus", top: int = VECTOR_REFERENCE_TOP, component: Optional[set] = None,
                           falkor_lists: Optional[Dict[str, List[Tuple[str, float]]]] = None, falkor_note: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Neo4j's own vector index list (vector-reference.json: for each node of the stored sample, the index's top k filtered to other, same-project, live
    nodes, by score) against the exact list from the export's vectors with the same rule (the nearest k over ALL nodes of the label, cut first, then the
    filters), per class (full, partial, none) and in total: overlap, ties and beyond for the missing and the extra, the lowest score of each list and the
    score difference per common pair (the numbers of _list_stats, the check vector_top_k uses). The sample is the file's own queried_ids: no rule is
    repeated here. Informative; no vector and no title. A node whose entry has an error, or that is not in the export, is skipped and counted."""
    if not reference or not isinstance(reference.get("nodes"), dict) or not reference["nodes"]:
        return {"reference_found": bool(reference), "where": where, "top": top, "informative": True,
                "reason": ("vector-reference.json holds no nodes" if reference else "no vector-reference.json beside the export or the latest export")}
    # the file says how many candidates the index was asked for ("asked": the cut) and how many are kept after the filters ("kept"); both come from the file
    top = int(reference.get("kept") or reference.get("k") or top)
    k = int(reference.get("asked") or reference.get("k") or top + 1)
    by_rid = {rid: (pos, pid, sup, u) for pos, rid, pid, sup, u in label_nodes}
    queried = [r for r in (reference.get("queried_ids") or list(reference["nodes"])) if r in reference["nodes"]]
    skipped: List[Dict[str, str]] = []
    items: List[Tuple[str, List[Tuple[str, float]], List[Tuple[str, float]]]] = []
    for rid in queried:
        entry = reference["nodes"][rid]
        if not isinstance(entry, dict) or entry.get("error") or not isinstance(entry.get("results"), list):
            skipped.append({"node": rid, "why": "the reference could not read it: " + str(entry.get("error") if isinstance(entry, dict) else "bad entry")[:60]})
            continue
        if rid not in by_rid:
            skipped.append({"node": rid, "why": "not in the export's vectors"})
            continue
        exact = _cut_first_fast(label_nodes, by_rid[rid][3], k, project_id, rid)[:top]
        other = sorted(((r["record_id"], float(r.get("score") or 0.0)) for r in entry["results"] if isinstance(r, dict) and r.get("record_id") and r["record_id"] != rid),
                       key=lambda t: (-t[1], t[0]))[:top]
        items.append((rid, exact, other))
    classes, total, beyond_nodes, side = _engine_block(items, component, top)
    falkor_block: Optional[Dict[str, Any]] = None
    if falkor_lists is not None:
        f_items = [(rid, exact, falkor_lists[rid]) for rid, exact, _o in items if rid in falkor_lists]
        f_classes, f_total, f_beyond, f_side = _engine_block(f_items, component, top)
        falkor_block = {"nodes_compared": f_total["nodes"], "nodes_without_a_list": len(items) - len(f_items), "classes": f_classes, "total": f_total,
                        "nodes_with_beyond_differences": f_beyond, "read": falkor_note or {},
                        "largest_component": ({"size": len(component), "sampled_inside": f_side["inside"]["nodes"], "sampled_outside": f_side["outside"]["nodes"],
                                               "inside": f_side["inside"], "outside": f_side["outside"]} if component is not None else {"available": False}),
                        "rule": "FalkorDB's own index with the reader's rule: db.idx.vector.queryNodes asked for the file's 'asked' candidates, the filters, the first 'kept', read only"}
    return {"reference_found": True, "where": where, "informative": True, "k": k, "top": top, "reference_as_of": reference.get("as_of"), "index": reference.get("index"),
            "index_options": reference.get("index_options"), "sample_rule": reference.get("sample_rule"), "queried": len(queried), "nodes_compared": total["nodes"],
            "skipped_count": len(skipped), "skipped": skipped[:20], "classes": classes, "total": total, "nodes_with_beyond_differences": beyond_nodes,
            "class_rule": f"full: {VECTOR_REFERENCE_FULL_AT} or more exact neighbours at {VECTOR_TOPK_THRESHOLD}; partial: 1 to {VECTOR_REFERENCE_FULL_AT - 1}; none: 0",
            "tie_rule": f"a miss or an extra is a tie when its score is within {VECTOR_TOPK_TIE} of the lowest score of the other list",
            "largest_component": ({"size": len(component), "sampled_inside": side["inside"]["nodes"], "sampled_outside": side["outside"]["nodes"], "inside": side["inside"],
                                   "outside": side["outside"], "from": "the exact pair graph of the function vectors (pair_set_exact), at the threshold"}
                                  if component is not None else {"available": False, "reason": "the exact pair set was not computed in this run"}),
            "falkordb_index": falkor_block if falkor_block is not None else {"available": False, "reason": "FalkorDB's own index was not asked in this run"},
            "side_by_side": ({c: {"exact_n": classes[c]["exact_n"], "neo4j": {"mean_share_found": classes[c]["mean_share_found"], "missing_beyond": classes[c]["missing_beyond"],
                                                                              "extra_beyond": classes[c]["extra_beyond"], "lowest_score_index": classes[c]["lowest_score_index"],
                                                                              "max_score_diff": classes[c]["max_score_diff"]},
                                  "falkordb": {"mean_share_found": falkor_block["classes"][c]["mean_share_found"], "missing_beyond": falkor_block["classes"][c]["missing_beyond"],
                                               "extra_beyond": falkor_block["classes"][c]["extra_beyond"], "lowest_score_index": falkor_block["classes"][c]["lowest_score_index"],
                                               "max_score_diff": falkor_block["classes"][c]["max_score_diff"]}} for c in classes} if falkor_block is not None else None)}


def vector_reference_evidence(s3: Any, bucket: str, prefix: str, run_ts: str, component: Optional[set] = None, fn: Any = None) -> Dict[str, Any]:
    block = read_export(s3, bucket, prefix, "gamma", run_ts)[0]
    ref, where = find_vector_reference(s3, bucket, prefix, block)
    nodes = export_label_nodes(s3, bucket, prefix, ["Task"], run_ts)["Task"]
    lists, note = None, None
    if fn is not None and ref and isinstance(ref.get("nodes"), dict):
        # FalkorDB's own index for the SAME stored ids, with the reader's rule, in the time budget; what the budget left out is counted
        ids = [r for r in (ref.get("queried_ids") or list(ref["nodes"])) if r in ref["nodes"]]
        lists, note = falkordb_index_lists(fn, "Task", ids, asked=int(ref.get("asked") or 145), kept=int(ref.get("kept") or ref.get("k") or 25))
    return vector_reference_check(nodes, ref, where, component=component, falkor_lists=lists, falkor_note=note)


def keyword_top_check(model: Dict[str, Any], reference: Optional[Dict[str, Any]], scorer_index_factory: Callable[[Dict[str, Dict[str, Any]]], Any],
                      anchors: List[str], where: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    if not reference or not isinstance(reference.get("anchors"), dict) or not reference["anchors"]:
        return {"reference_found": bool(reference), "where": where, "passed": False,
                "reason": ("keyword-reference.json holds no anchors" if reference else "no keyword-reference.json beside the export or the latest export")}
    as_of = str(reference.get("as_of") or "")
    rows: Dict[str, Dict[str, Any]] = {}
    for key, n in model["nodes"].items():
        p = n["props"]
        if p.get("record_id") and any(l in n["labels"] for l in ("Task", "Issue", "Feature", "Plan", "Lesson", "Document", "Recipe", "RecipeRun")):
            rows[key] = {"record_id": key, "project_id": p.get("project_id") or "", "labels": n["labels"], "title": p.get("title"),
                         "intent": p.get("intent"), "description": p.get("description"), "updated_at": p.get("updated_at")}
    index = scorer_index_factory(rows)
    per: Dict[str, Any] = {}
    dropped_anchors: List[Dict[str, str]] = []
    dropped_records = weak = ref_total = no_stamp_dropped = 0
    for a in anchors:
        entry = reference["anchors"].get(a)
        row = rows.get(a)
        if not isinstance(entry, dict) or not isinstance(entry.get("results"), list) or row is None:
            dropped_anchors.append({"anchor": a, "why": "not in the reference" if not isinstance(entry, dict) else "not in the export"})
            continue
        if entry.get("error"):
            dropped_anchors.append({"anchor": a, "why": "the reference could not read it: " + str(entry["error"])[:60]})
            continue
        if entry.get("updated_at") is not None and str(row.get("updated_at")) != str(entry["updated_at"]):
            dropped_anchors.append({"anchor": a, "why": "the anchor changed since the reference"})
            continue
        keep: List[str] = []
        for res in entry["results"]:
            rid = res.get("record_id") if isinstance(res, dict) else None
            if not rid or rid == a:
                continue
            ref_total += 1
            cur = rows.get(rid)
            if cur is None:
                dropped_records += 1
            elif res.get("updated_at") is not None:
                if str(cur.get("updated_at")) == str(res["updated_at"]):
                    keep.append(rid)
                else:
                    dropped_records += 1
            elif not (where or {}).get("same_export"):
                # no updated_at and the reference is not beside THIS export: "not updated after as_of" catches nothing on an older export; dropped, counted
                dropped_records += 1
                no_stamp_dropped += 1
            else:
                weak += 1
                if as_of and str(cur.get("updated_at") or "") > as_of:
                    dropped_records += 1
                else:
                    keep.append(rid)
        keep = keep[:V2_KEYWORD_TOP]
        if str(entry.get("project_id") or row.get("project_id") or "") != str(row.get("project_id") or ""):
            dropped_anchors.append({"anchor": a, "why": "the reference names another project"})
            continue
        # the scorer gets the entry's plain "text" (title plus intent, 300 characters), NEVER "query": that field is the Lucene text sent to Neo4j
        # (title:(a OR b)^3 ...), which the scorer would split into the words "title", "or" and the boosts. Not rebuilt from the export: an older
        # export may hold another title.
        query = entry.get("text")
        if not isinstance(query, str) or not query.strip():
            dropped_anchors.append({"anchor": a, "why": "the reference entry has no text"})
            continue
        ours = [r for r, _s in index.search(query, str(row.get("project_id") or ""), limit=V2_KEYWORD_TOP + 1) if r != a][:V2_KEYWORD_TOP]
        per[a] = {"overlap": (len(set(ours) & set(keep)) / len(keep)) if keep else None, "reference_kept": len(keep)}
    vals = [v["overlap"] for v in per.values() if v["overlap"] is not None]
    mean = sum(vals) / len(vals) if vals else None
    comparable = sum(1 for v in per.values() if v["overlap"] is not None and v["reference_kept"] >= V2_KEYWORD_MIN_KEPT)
    enough = comparable >= V2_KEYWORD_MIN_ANCHORS
    return {"reference_found": True, "where": where, "comparable_anchors": comparable, "required_comparable_anchors": V2_KEYWORD_MIN_ANCHORS,
            "required_kept_records_per_anchor": V2_KEYWORD_MIN_KEPT,
            **({} if enough else {"reason": "too few comparable records"}), "reference_as_of": as_of or None, "index": reference.get("index"), "top": V2_KEYWORD_TOP,
            "threshold_mean_overlap": V2_KEYWORD_MIN, "anchors_scored": len(vals), "anchors_dropped": len(dropped_anchors), "dropped_anchors": dropped_anchors,
            "records_dropped": dropped_records, "reference_records_total": ref_total,
            "records_dropped_no_updated_at_not_beside_this_export": no_stamp_dropped,
            "unchanged_check": ("updated_at equal in the reference and the export" if not weak else
                                f"weak for {weak} record(s): no updated_at in the reference, which lies beside this very export, so 'not updated after as_of' was used")
            + (f"; {no_stamp_dropped} record(s) without updated_at dropped because the reference is not beside this export" if no_stamp_dropped else ""),
            "mean_overlap": round(mean, 4) if mean is not None else None, "per_anchor": per, "passed": enough and mean >= V2_KEYWORD_MIN}


# --- 4 shortest paths of length 1 to 3 in both forms -----------------------------------------------------------------------------
def path_edge_types(model: Dict[str, Any]) -> List[str]:
    """The relationship types that never touch a Project node: the hub every record belongs to makes any two records two hops apart."""
    project = {k for k, n in model["nodes"].items() if "Project" in n["labels"]}
    touching = {t for t, s, e in model["edges"] if s in project or e in project}
    return sorted({t for t, _s, _e in model["edges"]} - touching)


def bfs_distances(model: Dict[str, Any], start: str, types: List[str], limit: int = 3) -> Dict[str, int]:
    adj: Dict[str, List[str]] = collections.defaultdict(list)
    for t, s, e in model["edges"]:
        if t in types:
            adj[s].append(e)
            adj[e].append(s)
    dist = {start: 0}
    frontier = [start]
    for d in range(1, limit + 1):
        nxt = []
        for u in frontier:
            for v in sorted(adj.get(u, [])):
                if v not in dist:
                    dist[v] = d
                    nxt.append(v)
        frontier = sorted(nxt)
    return dist


def path_statements(types: List[str]) -> Dict[str, str]:
    union = "|".join(_ident(t) for t in types)
    return {
        "neo4j_form": f"MATCH (a {{record_id: $a}}), (b {{record_id: $b}}), p = shortestPath((a)-[:{union}*..3]-(b)) RETURN length(p) AS hops",
        "with_bound_form": f"MATCH (a {{record_id: $a}}), (b {{record_id: $b}}) WITH a, b, shortestPath((a)-[:{union}*..3]-(b)) AS p "
                           "WHERE p IS NOT NULL RETURN length(p) AS hops",
    }


def shortest_paths_check(fn: "GraphFunction", model: Dict[str, Any], anchors: List[str]) -> Dict[str, Any]:
    types = path_edge_types(model)
    if not types:
        return {"edge_types": [], "passed": False, "reason": "the export has no relationship type that avoids the Project hub"}
    stmts = path_statements(types)
    ms: Dict[str, Dict[int, List[float]]] = {f: {n: [] for n in V2_PATH_LENGTHS} for f in stmts}
    pairs: Dict[int, List[Tuple[str, str]]] = {n: [] for n in V2_PATH_LENGTHS}
    for a in anchors:
        if a not in model["nodes"]:
            continue
        dist = bfs_distances(model, a, types)
        for n in V2_PATH_LENGTHS:
            if len(pairs[n]) < V2_PATH_PAIRS_PER_LENGTH:
                far = sorted(k for k, d in dist.items() if d == n)
                if far:
                    pairs[n].append((a, far[0]))
    result: Dict[str, Any] = {"edge_types": types, "statements": stmts, "pairs": {str(n): len(p) for n, p in pairs.items()}, "forms": {}}
    wrong: List[Dict[str, Any]] = []
    for form, cypher in stmts.items():
        outcome = {"equal": 0, "different": 0, "rejected": 0, "first_error": None}
        for n, plist in pairs.items():
            for a, b in plist:
                try:
                    rows = _timed(fn, cypher, {"a": a, "b": b}, ms[form][n])
                except Exception as exc:  # noqa: BLE001 - the Neo4j form may be refused by the engine (DIALECT): counted, said
                    outcome["rejected"] += 1
                    outcome["first_error"] = outcome["first_error"] or type(exc).__name__ + ": " + str(exc)[:160]
                    continue
                hops = rows[0].get("hops") if rows else None
                if hops == n:
                    outcome["equal"] += 1
                else:
                    outcome["different"] += 1
                    wrong.append({"form": form, "length": n, "anchor": a, "engine_hops": hops})
        outcome["timing_by_length"] = {str(n): _timing_summary(v) for n, v in ms[form].items()}
        result["forms"][form] = outcome
    total = sum(len(p) for p in pairs.values())
    wb, nf = result["forms"]["with_bound_form"], result["forms"]["neo4j_form"]
    result["wrong_answers"] = wrong
    # Which form production sends to FalkorDB: graph_query_api's non-Neo4j branch sends the WITH-bound form; the Neo4j form (shortestPath in MATCH) is sent
    # to Neo4j only. A form production sends must answer every pair right (a refusal is a failure); a form it does not send is recorded, not decided on.
    result["production_sends_to_falkordb"] = {"with_bound_form": True, "neo4j_form": False,
                                              "source": "graph_query_api/lambda_function.py: the non-Neo4j branch of the path search and of the pathway walk"}
    result["both_forms_ran_on_the_engine"] = bool(total) and all(f["equal"] + f["different"] + f["rejected"] == total for f in result["forms"].values())
    sent_ok = all(result["forms"][f]["equal"] == total for f, sends in result["production_sends_to_falkordb"].items() if sends is True)
    result["passed"] = bool(total) and all(len(p) > 0 for p in pairs.values()) and sent_ok and not wrong
    result["neo4j_form_note"] = "refused by the engine" if nf["rejected"] == total else ("answers" if nf["rejected"] == 0 else "partly refused")
    return result


# --- 5 edge-list export ----------------------------------------------------------------------------------------------------------
EDGE_LIST_CYPHER = "MATCH (a)-[r]->(b) RETURN id(r) AS i ORDER BY i SKIP $skip LIMIT $n"


def edge_list_count(fn: "GraphFunction", page: int = COMPARE_PAGE) -> Tuple[int, Dict[str, Any]]:
    timing: Dict[str, Any] = {"calls": 0, "ms_total": 0, "ms_max_call": 0, "page": page}
    n = sum(1 for _ in _paged(fn, EDGE_LIST_CYPHER, page, timing, "edge list"))
    return n, timing


def edge_list_check(fn: "GraphFunction", model: Dict[str, Any], export_relationship_rows: int) -> Dict[str, Any]:
    got, timing = edge_list_count(fn)
    loadable = len(model["edges"])
    return {"edges_in_engine_edge_list": got, "relationships_in_export": export_relationship_rows, "of_which_with_both_ends": loadable,
            "export_rows_without_a_loadable_end": model["edges_without_loadable_end"], "timing": timing,
            "ranking_reads_the_edge_list": False,
            "passed": got == loadable}


def _load_keyword_scorer() -> Callable[[Dict[str, Dict[str, Any]]], Any]:
    import importlib.util

    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.normpath(os.path.join(here, "..", "..", "backend", "lambda", "graph_query_api", "keyword_scorer.py"))
    spec = importlib.util.spec_from_file_location("keyword_scorer", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod.KeywordIndex


PROOF_WINDOW_H = 2   # the evaluator proves itself on the Neo4j export that lies next after the digest's event time, at most this many hours after it


def _proof_graph(loader: Callable[[], Tuple[Dict[str, Any], bytes, bytes]], info: Optional[Dict[str, Any]]) -> Any:
    block, nodes_raw, rels_raw = loader()
    if info is not None:
        info["integrity"] = block.get("integrity")
        info["sha256_checked"] = bool(block.get("integrity")) and all(
            (block["integrity"].get(n) or {}).get("size_matches") and (block["integrity"].get(n) or {}).get("sha256_matches") for n in ("nodes", "relationships"))
    return export_evaluator_graph(nodes_raw, rels_raw)


# The deploy role holds no s3:ListBucket on the backup bucket, so the proof export of a digest is first looked up in this small fixed table (digest run id -> run_ts of
# the Neo4j export next after it, read in the backup function's log by the lead); the listing is only the fallback. An entry still has to pass the rule in code.
PROOF_EXPORT_TABLE: Dict[str, str] = {"a6af34fb2820efe0369d7b813ac4732f": "20261226T043847Z"}


def _manifest_engine(s3: Any, bucket: str, prefix: str, ts: str) -> str:
    raw = s3.get_object(Bucket=bucket, Key=f"{prefix}{ts[:4]}/{ts[4:6]}/{ts[6:8]}/{ts}/manifest.json")["Body"].read()
    return str(json.loads(raw).get("engine") or "neo4j")


def find_proof_export_run(s3: Any, bucket: str, prefix: str, event_time: str, digest_run_id: str = "", table: Optional[Dict[str, str]] = None
                          ) -> Tuple[Optional[str], str, str]:
    """(run_ts, note, source): the Neo4j export that lies next after ``event_time`` (the digest's), at most PROOF_WINDOW_H hours after it, found FIRST in the fixed
    table (digest run id -> run_ts) and only then by listing the day prefixes. Whatever the source, the rule is checked in code: after the event time, at most
    PROOF_WINDOW_H hours later, manifest engine not falkordb; an entry that fails it is unavailable (no fallback). A FalkorDB export is skipped in the listing.
    No export, an unknown digest id with a listing that is denied, or a bad entry: (None, why, source) and the evaluator is not proven."""
    try:
        when = datetime.datetime.strptime(event_time, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except (TypeError, ValueError):
        return None, f"the digest's event_time {event_time!r} is not a time", "none"
    end = when + datetime.timedelta(hours=PROOF_WINDOW_H)

    def minutes(ts: str) -> int:
        return int((datetime.datetime.strptime(ts, "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc) - when).total_seconds() // 60)

    entry = (PROOF_EXPORT_TABLE if table is None else table).get(digest_run_id) if digest_run_id else None
    if entry:
        try:
            t = datetime.datetime.strptime(entry, "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
            if not RUN_TS_RE.match(entry) or not (when < t <= end):
                return None, f"the table's export {entry} is not within {PROOF_WINDOW_H} hours after the digest ({event_time})", "table"
            if _manifest_engine(s3, bucket, prefix, entry) == "falkordb":
                return None, f"the table's export {entry} is a FalkorDB export", "table"
        except Exception as exc:  # noqa: BLE001
            return None, f"the table's export {entry} could not be checked ({type(exc).__name__}: {str(exc)[:120]})", "table"
        return entry, f"the Neo4j export next after the digest ({event_time}), {minutes(entry)} minutes later", "table"
    found: List[str] = []
    try:
        for day in sorted({when.date(), end.date()}):
            day_prefix = f"{prefix}{day:%Y}/{day:%m}/{day:%d}/"
            token = None
            while True:
                kw = {"Bucket": bucket, "Prefix": day_prefix, "Delimiter": "/"}
                if token:
                    kw["ContinuationToken"] = token
                page = s3.list_objects_v2(**kw)
                for cp in page.get("CommonPrefixes") or []:
                    ts = cp["Prefix"][len(day_prefix):].strip("/")
                    if RUN_TS_RE.match(ts):
                        t = datetime.datetime.strptime(ts, "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
                        if when < t <= end:
                            found.append(ts)
                token = page.get("NextContinuationToken") if page.get("IsTruncated") else None
                if not token:
                    break
    except Exception as exc:  # noqa: BLE001
        return None, f"the digest run id is not in the table and the export runs after the digest could not be listed ({type(exc).__name__}: {str(exc)[:120]})", "listing"
    for ts in sorted(found):
        try:
            if _manifest_engine(s3, bucket, prefix, ts) == "falkordb":
                continue
        except Exception:  # noqa: BLE001 - a run without a readable manifest is not an export to prove on
            continue
        return ts, f"the Neo4j export next after the digest ({event_time}), {minutes(ts)} minutes later", "listing"
    return None, f"no Neo4j export lies within {PROOF_WINDOW_H} hours after the digest ({event_time})", "listing"


def prove_v2(fn: "GraphFunction", export: Tuple[Dict[str, Any], bytes, bytes], run_id: str, keyword_reference: Optional[Dict[str, Any]],
             keyword_where: Optional[Dict[str, Any]] = None, neo4j_statements: Optional[Dict[str, Any]] = None, neo4j_meta: Optional[Dict[str, Any]] = None,
             index_labels: Optional[List[str]] = None, scorer_index_factory: Optional[Callable[..., Any]] = None,
             export_relationship_rows: Optional[int] = None, falkordb_docs: Optional[Callable[[List[str]], Dict[str, Dict[str, Any]]]] = None,
             proof_export: Optional[Callable[[], Tuple[Dict[str, Any], bytes, bytes]]] = None, proof_info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """``proof_export`` loads the Neo4j export that the evaluator proves itself on (see hot_path_set_check); ``proof_info`` describes it, or says why there is none."""
    block, nodes_raw, rels_raw = export
    if is_live_key(fn.graph):
        raise EmptyRefused(f"{fn.graph!r} is the live key: V2 is proven on rehearsal keys only")
    model = _export_model(nodes_raw, rels_raw)
    rel_rows = export_relationship_rows if export_relationship_rows is not None else len(model["edges"]) + model["edges_without_loadable_end"]
    labels = index_labels if index_labels is not None else [l for l, _p, _d in derived_index_spec()]
    parts = {
        "hot_path": hot_path_set_check(fn, lambda: export_evaluator_graph(nodes_raw, rels_raw), falkordb_docs, neo4j_statements, neo4j_meta,
                                       (lambda: _proof_graph(proof_export, proof_info)) if proof_export is not None else None, proof_info),
        "vector_top10": vector_top_check(fn, model, V2_ANCHORS_GAMMA, labels),
        "keyword_top20": keyword_top_check(model, keyword_reference, scorer_index_factory or _load_keyword_scorer(), list(V2_ANCHORS_GAMMA), keyword_where),
        "shortest_paths": shortest_paths_check(fn, model, V2_ANCHORS_GAMMA),
        "edge_list": edge_list_check(fn, model, rel_rows),
    }
    cap_note = ("The canon's 10,000-row limit is left as it is: 'fails_cap_or_size' is the honest result on a production-size export, not decided and not passed. "
                "Expected to hit it on a production-size export (15.6k nodes, Project hub): R02, R24 and R63 (neighbours within two or three hops through the hub), "
                "and R04, R17, R19, R20 for a broad search word. For ENC-TSK-T85-1C only the keyword part counts; the hot-path part is not part of that "
                "proof. A production proof needs its own way (per hop or paged), noted for ENC-PLN-112.")
    return {"command": "compare-graphs", "part": "v2", "cap_note": cap_note, "run_id": run_id, "graph": fn.graph, "run_prefix": block.get("run_prefix"),
            "export_integrity": block.get("integrity"), "anchors": len(V2_ANCHORS_GAMMA), "thresholds": {"vector_mean_overlap": V2_VECTOR_MIN,
            "keyword_mean_overlap": V2_KEYWORD_MIN}, **parts, "passed": all(p.get("passed") for p in parts.values())}


# ------------------------------------------------------------------------------------------------
# repair-from-export (ENC-TSK-T85-0R): the last VERIFIED export is the truth; nodes and relationships that are missing from, or differ
# in, the loaded graph are written from it. Only what is missing or different is written. "Extra" is counted, never deleted (a delete
# is not in this command; it needs the lead's word per run and its own change). Anything that changed after the START of the export is
# not repaired and not counted as a difference: it is reported as "changed since export".
#   Nodes carry updated_at (graph_sync projects it: NODE_PROPERTIES); a node without a readable updated_at (Project, placeholders, ...)
#   cannot be told old from new and is reported separately, never repaired. Relationships carry NO reliable time (a typed relationship
#   record has created_at, a field edge has none): a relationship is "changed since export" when either end node is, or when its own
#   created_at is after the start; nothing else is assumed.
# ------------------------------------------------------------------------------------------------
REPAIR_BATCH = 200


def repair_node_cypher(label_expr: str, kp: str, vec_keys: Iterable[str] = ()) -> str:
    """The node write: MERGE by key, then only where the node is new to the graph or older than $start (the time condition is IN the write)."""
    vec_sets = "".join(f", n.{_ident(k)} = vecf32(r.vecs.{_ident(k)})" for k in vec_keys)
    return (f"UNWIND $rows AS r MERGE (n:{label_expr} {{{_ident(kp)}: r.k}}) "
            f"WITH n, r WHERE n.updated_at IS NULL OR substring(n.updated_at, 0, 19) < $start "
            f"SET n = r.props{vec_sets} RETURN count(n) AS w")


def repair_rel_cypher(sl: str, skp: str, el: str, ekp: str, rtype: str, how: str) -> str:
    """The relationship write: both ends older than $start (or without updated_at); 'merge' (a single missing edge: only if there is still
    none of the type between the ends) or 'create' (pairs with several edges of the type)."""
    head = (f"UNWIND $rows AS r MATCH (a:{':'.join(_ident(x) for x in sl.split(':'))} {{{_ident(skp)}: r.s}}), "
            f"(b:{':'.join(_ident(x) for x in el.split(':'))} {{{_ident(ekp)}: r.e}}) "
            f"WHERE (a.updated_at IS NULL OR substring(a.updated_at, 0, 19) < $start) "
            f"AND (b.updated_at IS NULL OR substring(b.updated_at, 0, 19) < $start) ")
    if how == "merge":
        return head + f"MERGE (a)-[x:{_ident(rtype)}]->(b) ON CREATE SET x = r.props RETURN count(x) AS w"
    return head + f"CREATE (a)-[x:{_ident(rtype)}]->(b) SET x = r.props RETURN count(x) AS w"


REL_UPDATE_LIST_MAX = 200  # raised from 50: the evidence is chunked (200 KB per log event), 200 entries are about 100 KB


def rel_updates_digest(rel_updates: List[Dict[str, Any]]) -> str:
    """ENC-TSK-T85-0W: sha256 over the FULL sorted list of planned property updates (type, both ends, the export's values that would be set AND
    FalkorDB's present values of the same properties, in canonical form: an edge dual-write changes after the dry run changes the digest). A person checks the listed updates against the log; the writing run proves it has the same plan by this digest."""
    rows = sorted(json.dumps([list(u["rk"]), {k: canonical_value(v) for k, v in sorted(u["props"].items())},
                              {k: canonical_value(v) for k, v in sorted(u.get("fk", {}).items())}], sort_keys=True, default=str)
                  for u in rel_updates)
    return hashlib.sha256("\n".join(rows).encode("utf-8")).hexdigest()


def repair_rel_update_cypher(sl: str, skp: str, el: str, ekp: str, rtype: str) -> str:
    """ENC-TSK-T85-0W: the properties of the ONE existing edge of a type between two ends are set from the export (SET x += r.props, never a
    removal), only while both ends are older than $start (or without updated_at), as in the other repair writes."""
    return (f"UNWIND $rows AS r MATCH (a:{':'.join(_ident(x) for x in sl.split(':'))} {{{_ident(skp)}: r.s}})-[x:{_ident(rtype)}]->"
            f"(b:{':'.join(_ident(x) for x in el.split(':'))} {{{_ident(ekp)}: r.e}}) "
            f"WHERE (a.updated_at IS NULL OR substring(a.updated_at, 0, 19) < $start) "
            f"AND (b.updated_at IS NULL OR substring(b.updated_at, 0, 19) < $start) "
            f"SET x += r.props RETURN count(x) AS w")


def repair_node_create_cypher(label_expr: str, kp: str, vec_keys: Iterable[str] = ()) -> str:
    """ENC-TSK-T85-0Y: the write for a node that is MISSING and has no time property: MERGE by key with ON CREATE SET only, so a node that
    exists by the time of the write (dual-write made it between the plan and now) is matched and NOT changed. The temporary flag marks the
    nodes this statement created, so the count is of created nodes only (the function's write counters are not on gamma yet)."""
    vec_sets = "".join(f", n.{_ident(k)} = vecf32(r.vecs.{_ident(k)})" for k in vec_keys)
    return (f"UNWIND $rows AS r MERGE (n:{label_expr} {{{_ident(kp)}: r.k}}) ON CREATE SET n = r.props{vec_sets}, n.repair_created_flag = true "
            f"WITH n WHERE n.repair_created_flag IS NOT NULL REMOVE n.repair_created_flag RETURN count(n) AS w")


def repair_node_update_cypher(label_expr: str, kp: str, names: Iterable[str], vec_keys: Iterable[str] = ()) -> str:
    """ENC-TSK-T85-0Y, ENC-ISS-A23: the write for a node that DIFFERS and has no time property. ONLY the differing properties are set, each to the
    export's value (r.ex.<name>; a null removes the property); every other property of the node is left as it is. Written only while each differing
    property still holds the value the plan read (r.fk): a node dual-write changed between the plan and the write is held back. A node whose only
    difference is a vector is never planned (a vector cannot be guarded), so the vector is set only together with a guarded plain property."""
    names = list(names)
    if not names:
        raise ValueError("a node update needs at least one differing plain property to guard")
    guards = " AND ".join(f"(n.{_ident(k)} = r.fk.{_ident(k)} OR (n.{_ident(k)} IS NULL AND r.fk.{_ident(k)} IS NULL))" for k in names)
    sets = ", ".join(f"n.{_ident(k)} = r.ex.{_ident(k)}" for k in names)
    sets += "".join(f", n.{_ident(k)} = vecf32(r.vecs.{_ident(k)})" for k in vec_keys)
    return f"UNWIND $rows AS r MATCH (n:{label_expr} {{{_ident(kp)}: r.k}}) WHERE {guards} SET {sets} RETURN count(n) AS w"


def repair_rel_diagnose_cypher(sl: str, skp: str, el: str, ekp: str) -> str:
    """ENC-TSK-T85-0Y: READ ONLY. For each planned relationship (r.i is its number): how many nodes each end matches, each end's raw updated_at,
    and whether the write's time test (text of the first 19 characters before $start, or no updated_at) passes on it. The same match as
    repair_rel_cypher; toString() keeps a value that is not text from failing the whole read (the raw value is returned beside it)."""
    return (f"UNWIND $rows AS r OPTIONAL MATCH (a:{':'.join(_ident(x) for x in sl.split(':'))} {{{_ident(skp)}: r.s}}) WITH r, collect(a) AS xs "
            f"OPTIONAL MATCH (b:{':'.join(_ident(x) for x in el.split(':'))} {{{_ident(ekp)}: r.e}}) WITH r, xs, collect(b) AS ys "
            f"RETURN r.i AS i, size(xs) AS na, size(ys) AS nb, [x IN xs | x.updated_at] AS ta, [y IN ys | y.updated_at] AS tb, "
            f"[x IN xs | x.updated_at IS NULL OR substring(toString(x.updated_at), 0, 19) < $start] AS oka, "
            f"[y IN ys | y.updated_at IS NULL OR substring(toString(y.updated_at), 0, 19) < $start] AS okb")


def _raw_time(value: Any, start: Any) -> Dict[str, Any]:
    """An end's updated_at as stored, its type, and what the PLAN's reading (an ISO time compared with the export start) says of it."""
    t = _parse_ts(value)
    return {"value": value if isinstance(value, str) else repr(value)[:60], "type": type(value).__name__,
            "plan_reads_it_as": "no time" if value is None else ("unreadable" if t is None else ("not before the export start" if t >= start else "before the export start"))}


def diagnose_relationships(fn: "GraphFunction", planned: List[Dict[str, Any]], start19: str, start: Any) -> List[Dict[str, Any]]:
    """ENC-TSK-T85-0Y: why would (or did) the write of each planned relationship not happen? Read only. One entry per relationship:
    reason would_be_written / end_not_found (which end) / several_matches (which end, how many) / held_by_time (both ends' raw updated_at, the
    write's own verdict and the plan's reading) / diagnosis_failed (the read itself failed: the message)."""
    out: List[Dict[str, Any]] = []
    groups: Dict[Tuple[str, str, str, str], List[Tuple[int, Dict[str, Any]]]] = collections.defaultdict(list)
    for n, item in enumerate(planned):
        rtype, sl, sk, el, ek = item["rk"]
        groups[(sl, item["skp"], el, item["ekp"])].append((n, item))
    for (sl, skp, el, ekp), members in groups.items():
        for chunk in _batches(members, REPAIR_BATCH):
            rows = [{"i": n, "s": it["rk"][2], "e": it["rk"][4]} for n, it in chunk]
            try:
                got = {int(r["i"]): r for r in fn.query(repair_rel_diagnose_cypher(sl, skp, el, ekp), {"rows": rows, "start": start19})}
                failure = None
            except Exception as exc:  # noqa: BLE001
                got, failure = {}, f"{type(exc).__name__}: {str(exc)[:200]}"
            for n, it in chunk:
                rtype, _sl, sk, _el, ek = it["rk"]
                entry: Dict[str, Any] = {"type": rtype, "start": [sl, sk], "end": [el, ek]}
                r = got.get(n)
                if r is None:
                    entry.update(reason="diagnosis_failed", detail=failure or "the read returned no row for it")
                elif int(r["na"]) == 0 or int(r["nb"]) == 0:
                    entry.update(reason="end_not_found", detail={"start_matches": int(r["na"]), "end_matches": int(r["nb"])})
                elif int(r["na"]) > 1 or int(r["nb"]) > 1:
                    entry.update(reason="several_matches", detail={"start_matches": int(r["na"]), "end_matches": int(r["nb"])})
                elif not all(r["oka"]) or not all(r["okb"]):
                    entry.update(reason="held_by_time", detail={"write_time_test_passes": {"start": bool(all(r["oka"])), "end": bool(all(r["okb"]))},
                                                               "start_updated_at": _raw_time(r["ta"][0], start), "end_updated_at": _raw_time(r["tb"][0], start)})
                else:
                    entry.update(reason="would_be_written")
                out.append(entry)
    return out


def _diagnosis_evidence(entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_reason: Dict[str, int] = collections.Counter(e["reason"] for e in entries)
    open_ones = [e for e in entries if e["reason"] != "would_be_written"]
    return {"total": len(entries), "by_reason": dict(sorted(by_reason.items())), "not_written_listed": open_ones[:ID_LIST_MAX],
            "not_written_total": len(open_ones), "listed_max": ID_LIST_MAX}


NODE_UPDATE_LIST_MAX = 200   # as for the relationship updates: the evidence lists at most this many, and a digest is refused above it
ID_LIST_MAX = 200            # ids per difference class in the evidence


def node_updates_digest(node_updates: List[Dict[str, Any]]) -> str:
    """ENC-TSK-T85-0Y: sha256 over the FULL sorted list of planned node updates: the node, the differing property names, the export's values and
    FalkorDB's present values of those properties (scalars as values, a vector by its digest), and the digest of the whole property set on each
    side. A node dual-write changes after the dry run changes the digest."""
    def val(k: str, v: Any) -> Any:
        return {"vector_float32": vector_digest(v)} if _is_vector(v) else canonical_value(v)

    rows = sorted(json.dumps([list(u["nk"]), u["names"], {k: val(k, u["ex"]["props"].get(k)) for k in u["names"]},
                              {k: val(k, u["fk_props"].get(k)) for k in u["names"]}, property_digest(u["ex"]["props"]), property_digest(u["fk_props"])],
                             sort_keys=True, default=str) for u in node_updates)
    return hashlib.sha256("\n".join(rows).encode("utf-8")).hexdigest()


def updates_digest_all(rel_updates: List[Dict[str, Any]], node_updates: List[Dict[str, Any]]) -> str:
    """The one digest a writing run is given: the relationship updates' digest alone while no node update is planned (unchanged), else both."""
    rel = rel_updates_digest(rel_updates)
    return rel if not node_updates else hashlib.sha256((rel + "\n" + node_updates_digest(node_updates)).encode("utf-8")).hexdigest()


REPAIR_PROPERTIES_READ = "MATCH (n:`RepairA` {record_id: $rid}) RETURN properties(n) AS pr"
REPAIR_REL_PROPERTIES_READ = "MATCH (:`RepairA` {record_id: $a})-[r:`RELATED_TO`]->(:`RepairA` {record_id: $b}) RETURN properties(r) AS pr"


READ_FLIP_SEED = ("CREATE (a:RfA {k: 1, title: 't'})-[:RF_REL {w: 2}]->(b:RfA {k: 2})")
READ_FLIP_VALUES = "MATCH p = (a:RfA {k: 1})-[r:RF_REL]->(b:RfA {k: 2}) RETURN a, r, p, 1 AS one, [a.k] AS ks, {kind: 'node'} AS mp"
READ_FLIP_VECTOR_SEED = "CREATE (:RfV {k: 1, embedding: vecf32([0.5, 0.25, 0.125, 1.0])}), (:RfV {k: 2, embedding: vecf32([0.5, 0.25, 0.25, 1.0])})"
READ_FLIP_VECTOR_INDEX = "CREATE VECTOR INDEX FOR (n:RfV) ON (n.embedding) OPTIONS {dimension: 4, similarityFunction: 'cosine'}"
# The nearest neighbours of a MATCHED node's own vector, in one statement, read only (the seam asks whether the engine accepts it).
READ_FLIP_VECTOR_QUERY = ("MATCH (m:RfV {k: 1}) CALL db.idx.vector.queryNodes('RfV', 'embedding', 2, m.embedding) YIELD node, score "
                          "RETURN node.k AS k, score ORDER BY score")


def read_flip_checks(fn: GraphFunction) -> List[Dict[str, Any]]:
    """What the read flip needs of the function (ENC-TSK-T87-0E), proven on the engine on the run's own scratch key (last in the run): a node, a relationship and
    a path come back as marked values ($graph) and plain values, even a map with kind = 'node', stay plain; write counters; the module
    version; an op transaction answers per statement, runs the statements after a failed one (the engine has no rollback) and names the first
    failure; and, read only and informative, whether the engine takes a matched node's own vector as the argument of the vector query.
    These use the function's raw replies, not fn.query."""
    out: List[Dict[str, Any]] = []
    key = fn.graph

    def call(op: str, **kw: Any) -> Dict[str, Any]:
        body = fn._invoke({"op": op, "graph": key, **kw})
        if not isinstance(body, dict):
            raise RuntimeError(f"op {op} did not return an object")
        return body

    def q(cypher: str, params: Optional[Dict[str, Any]] = None, read_only: bool = False) -> Dict[str, Any]:
        return call("query", cypher=cypher, params=params or {}, read_only=read_only)

    def count(label: str) -> int:
        return int(q(f"MATCH (n:{label}) RETURN count(n) AS c", read_only=True)["rows"][0][0])

    def values() -> List[Dict[str, Any]]:
        q("MATCH (n) DETACH DELETE n")
        return [{"seeded": q(READ_FLIP_SEED), "read": q(READ_FLIP_VALUES, read_only=True)}]

    def values_ok(r: List[Dict[str, Any]]) -> bool:
        s, rd = r[0]["seeded"], r[0]["read"]
        a, rel, path = rd["rows"][0][0], rd["rows"][0][1], rd["rows"][0][2]
        row = rd["rows"][0]
        return (s["counters"].get("nodes_created") == 2 and s["counters"].get("relationships_created") == 1 and s["counters"].get("properties_set", 0) >= 3
                and isinstance(a, dict) and a.get("$graph") == "node" and a.get("labels") == ["RfA"] and a.get("properties", {}).get("k") == 1 and isinstance(a.get("id"), int)
                and isinstance(rel, dict) and rel.get("$graph") == "relationship" and rel.get("type") == "RF_REL" and rel.get("properties", {}).get("w") == 2
                and rel.get("start") == a.get("id") and isinstance(rel.get("end"), int)
                and isinstance(path, dict) and path.get("$graph") == "path" and len(path["nodes"]) == 2 and len(path["relationships"]) == 1
                and path["nodes"][0].get("id") == a.get("id") and path["relationships"][0].get("type") == "RF_REL"
                and row[3] == 1 and row[4] == [1] and row[5] == {"kind": "node"} and rd["counters"].get("nodes_created") == 0)

    out.append(_check("function_typed_values_and_counters", READ_FLIP_VALUES, values, values_ok))

    def version() -> List[Dict[str, Any]]:
        return [fn._invoke({"op": "health"})]

    out.append(_check("function_health_reports_module_version", "health", version,
                      lambda r: r[0].get("ok") is True and isinstance(r[0].get("module_version"), int) and r[0]["module_version"] >= 60000))

    def transaction() -> List[Dict[str, Any]]:
        q("MATCH (n) DETACH DELETE n")
        done = call("transaction", statements=[
            {"query": "UNWIND $rows AS r MERGE (n:RfT {k: r.k}) SET n += r.props", "params": {"rows": [{"k": 1, "props": {"a": 1}}, {"k": 2, "props": {"a": 2}}]}},
            {"query": "MATCH (n:RfT) RETURN count(n) AS c", "params": {}},  # order: it sees the first statement's writes
            {"query": "CREATE (:RfZ {k: $x})", "params": {"x": 1}},
            {"query": "MATCH (a:RfT {k: $x}) SET a.q = 1 / 0", "params": {"x": 1}},
            {"query": "MATCH (a:RfT {k: $x}), (b:RfT {k: $y}) MERGE (a)-[:RF_T]->(b)", "params": {"x": 1, "y": 2}}])
        return [{"done": done, "kept_before": count("RfZ"), "after": count("RfT")}]

    def transaction_ok(r: List[Dict[str, Any]]) -> bool:
        d = r[0]["done"]
        res = d.get("results", [])
        return (len(res) == 5 and d.get("failed_index") == 3 and res[0].get("counters", {}).get("nodes_created") == 2
                and res[1].get("rows") == [[2]]  # order and isolation: the second statement reads the first one's writes, in the same reply
                and all("error" not in res[i] for i in (0, 1, 2, 4)) and "error" in res[3]
                and res[4]["counters"].get("relationships_created") == 1  # the statement after the failed one still ran
                and r[0]["kept_before"] == 1 and r[0]["after"] == 2)  # and the earlier statements stay: nothing was rolled back

    out.append(_check("function_transaction_runs_all_and_names_the_first_failure", "op transaction", transaction, transaction_ok))

    def vector() -> List[Dict[str, Any]]:
        q("MATCH (n) DETACH DELETE n")
        q(READ_FLIP_VECTOR_SEED)
        q(READ_FLIP_VECTOR_INDEX)
        return [q(READ_FLIP_VECTOR_QUERY, read_only=True)]

    out.append(_check("vector_query_with_a_matched_nodes_own_vector", READ_FLIP_VECTOR_QUERY, vector,
                      lambda r: [x[0] for x in r[0]["rows"]] == [1, 2], required=False))
    try:
        q("MATCH (n) DETACH DELETE n")
    except Exception as exc:  # noqa: BLE001
        out.append({"name": "function_read_flip_cleanup", "required": False, "ok": False, "error": str(exc)[:200]})
    return out


def repair_shape_checks(fn: "GraphFunction") -> List[Dict[str, Any]]:
    """The repair's write shapes, each run on the scratch graph with a read-back (ENC-TSK-T85-0R): the node MERGE with the time condition,
    the vector set, the single-edge MERGE ... ON CREATE SET with the condition on both ends, several edges with CREATE, and the
    properties(n) / properties(r) reads that compare-graphs and the repair depend on. The first statement run proves them on the engine
    BEFORE any apply."""
    start = "2026-06-01T00:00:00"
    old, new = "2026-01-01T00:00:00Z", "2099-01-01T00:00:00Z"
    checks: List[Dict[str, Any]] = []
    node_q = repair_node_cypher("`RepairA`", "record_id")
    vec_q = repair_node_cypher("`RepairA`", "record_id", ["embedding"])
    one_q = repair_rel_cypher("RepairA", "record_id", "RepairA", "record_id", "RELATED_TO", "merge")
    many_q = repair_rel_cypher("RepairA", "record_id", "RepairA", "record_id", "RELATED_TO", "create")

    def seed() -> List[Dict[str, Any]]:
        fn.query("MATCH (n:`RepairA`) DETACH DELETE n")
        fn.query("CREATE (:`RepairA` {record_id: 'R1', title: 'old', updated_at: $o}), (:`RepairA` {record_id: 'R2', title: 'newer', updated_at: $n}), "
                 "(:`RepairA` {record_id: 'R4', title: 'end', updated_at: $o})", {"o": old, "n": new})
        return []

    def counts() -> Tuple[int, int]:
        return (int(fn.query("MATCH (n:`RepairA`) RETURN count(n) AS c")[0]["c"]),
                int(fn.query("MATCH (:`RepairA`)-[r]->(:`RepairA`) RETURN count(r) AS c")[0]["c"]))

    def node_check() -> List[Dict[str, Any]]:
        seed()
        rows = [{"k": "R1", "props": {"record_id": "R1", "title": "from export", "updated_at": old}},
                {"k": "R2", "props": {"record_id": "R2", "title": "OLD OVER NEWER", "updated_at": old}},
                {"k": "R3", "props": {"record_id": "R3", "title": "created", "updated_at": old}}]
        w = fn.query(node_q, {"rows": rows, "start": start})
        got = {r["k"]: r["t"] for r in fn.query("MATCH (n:`RepairA`) RETURN n.record_id AS k, n.title AS t")}
        return [{"w": w[0]["w"] if w else None, "got": got}]

    checks.append(_check("repair_node_merge_with_time_condition", node_q, node_check,
                         lambda r: r[0]["w"] == 2 and r[0]["got"] == {"R1": "from export", "R2": "newer", "R3": "created", "R4": "end"}))

    def vec_check() -> List[Dict[str, Any]]:
        seed()
        w = fn.query(vec_q, {"rows": [{"k": "R1", "props": {"record_id": "R1", "updated_at": old}, "vecs": {"embedding": [0.5] * 8}}],
                             "start": start})
        got = fn.query("MATCH (n:`RepairA` {record_id: 'R1'}) RETURN n.embedding IS NOT NULL AS has")
        return [{"w": w[0]["w"] if w else None, "has": got[0]["has"] if got else None}]

    checks.append(_check("repair_node_vector_set", vec_q, vec_check, lambda r: r[0]["w"] == 1 and r[0]["has"] is True))

    def single_check() -> List[Dict[str, Any]]:
        seed()
        rows = [{"s": "R1", "e": "R4", "props": {"weight": 1}}]
        first = fn.query(one_q, {"rows": rows, "start": start})
        second = fn.query(one_q, {"rows": rows, "start": start})  # still one edge afterwards
        held = fn.query(one_q, {"rows": [{"s": "R1", "e": "R2", "props": {"weight": 1}}], "start": start})  # R2 is newer than start
        c = counts()
        w = fn.query("MATCH (:`RepairA` {record_id: 'R1'})-[r:`RELATED_TO`]->(:`RepairA` {record_id: 'R4'}) RETURN r.weight AS w")
        return [{"first": first[0]["w"], "second": second[0]["w"], "held": held[0]["w"] if held else 0, "edges": c[1], "weight": w[0]["w"] if w else None}]

    checks.append(_check("repair_single_edge_merge_on_create_with_both_end_conditions", one_q, single_check,
                         lambda r: r[0]["first"] == 1 and r[0]["held"] == 0 and r[0]["edges"] == 1 and r[0]["weight"] == 1))

    def many_check() -> List[Dict[str, Any]]:
        seed()
        fn.query(many_q, {"rows": [{"s": "R1", "e": "R4", "props": {"weight": 1}}, {"s": "R1", "e": "R4", "props": {"weight": 2}}], "start": start})
        return [{"edges": counts()[1]}]

    checks.append(_check("repair_several_edges_create", many_q, many_check, lambda r: r[0]["edges"] == 2))

    upd_q = repair_rel_update_cypher("RepairA", "record_id", "RepairA", "record_id", "RELATED_TO")

    def update_check() -> List[Dict[str, Any]]:
        seed()
        fn.query(one_q, {"rows": [{"s": "R1", "e": "R4", "props": {"weight": 1, "reason": "a"}}], "start": start})
        w1 = fn.query(upd_q, {"rows": [{"s": "R1", "e": "R4", "props": {"weight": 9}}], "start": start})
        held = fn.query(upd_q, {"rows": [{"s": "R1", "e": "R2", "props": {"weight": 9}}], "start": start})  # R2 is newer than start
        r = fn.query(REPAIR_REL_PROPERTIES_READ, {"a": "R1", "b": "R4"})
        return [{"w": w1[0]["w"] if w1 else None, "held": held[0]["w"] if held else 0, "rel": r[0]["pr"] if r else None, "edges": counts()[1]}]

    checks.append(_check("repair_relationship_property_update_keeps_other_properties", upd_q, update_check,
                         lambda r: r[0]["w"] == 1 and r[0]["held"] == 0 and r[0]["edges"] == 1 and isinstance(r[0]["rel"], dict)
                         and r[0]["rel"].get("weight") == 9 and r[0]["rel"].get("reason") == "a"))

    def props_check() -> List[Dict[str, Any]]:
        seed()
        fn.query(one_q, {"rows": [{"s": "R1", "e": "R4", "props": {"weight": 7}}], "start": start})
        n = fn.query(REPAIR_PROPERTIES_READ, {"rid": "R1"})
        r = fn.query(REPAIR_REL_PROPERTIES_READ, {"a": "R1", "b": "R4"})
        return [{"node": n[0]["pr"] if n else None, "rel": r[0]["pr"] if r else None}]

    checks.append(_check("properties_function_on_a_node_and_a_relationship", REPAIR_PROPERTIES_READ, props_check,
                         lambda r: isinstance(r[0]["node"], dict) and r[0]["node"].get("title") == "old" and isinstance(r[0]["rel"], dict)
                         and r[0]["rel"].get("weight") == 7))
    create_q = repair_node_create_cypher("`RepairA`", "record_id")
    node_upd_q = repair_node_update_cypher("`RepairA`", "record_id", ["title"])

    def create_check() -> List[Dict[str, Any]]:
        seed()
        w = fn.query(create_q, {"rows": [{"k": "R1", "props": {"record_id": "R1", "title": "NOT WRITTEN"}},   # exists: matched, never changed
                                         {"k": "R7", "props": {"record_id": "R7", "title": "made"}}]})
        got = {r["k"]: r["t"] for r in fn.query("MATCH (n:`RepairA`) RETURN n.record_id AS k, n.title AS t")}
        flags = fn.query("MATCH (n:`RepairA`) WHERE n.repair_created_flag IS NOT NULL RETURN count(n) AS c")
        return [{"w": w[0]["w"] if w else None, "got": got, "flags": flags[0]["c"] if flags else None}]

    checks.append(_check("repair_node_create_on_create_only_never_changes_an_existing_node", create_q, create_check,
                         lambda r: r[0]["w"] == 1 and r[0]["got"].get("R1") == "old" and r[0]["got"].get("R7") == "made" and r[0]["flags"] == 0))

    def node_update_check() -> List[Dict[str, Any]]:
        seed()
        w = fn.query(node_upd_q, {"rows": [{"k": "R1", "ex": {"title": "from export"}, "fk": {"title": "old"}},       # still holds the planned value
                                           {"k": "R4", "ex": {"title": "from export"}, "fk": {"title": "something else"}}]})   # changed since the plan
        got = {r["k"]: r["t"] for r in fn.query("MATCH (n:`RepairA`) RETURN n.record_id AS k, n.title AS t")}
        kept = fn.query("MATCH (n:`RepairA` {record_id: 'R1'}) RETURN n.updated_at AS u")   # ENC-ISS-A23: a property that did not differ is left as it is
        return [{"w": w[0]["w"] if w else None, "got": got, "kept": kept[0]["u"] if kept else None}]

    checks.append(_check("repair_node_update_only_while_the_planned_value_still_holds", node_upd_q, node_update_check,
                         lambda r: r[0]["w"] == 1 and r[0]["got"].get("R1") == "from export" and r[0]["got"].get("R4") == "end"
                         and r[0]["kept"] == old))
    diag_q = repair_rel_diagnose_cypher("RepairA", "record_id", "RepairA", "record_id")

    def diag_check() -> List[Dict[str, Any]]:
        seed()
        got = fn.query(diag_q, {"rows": [{"i": 0, "s": "R1", "e": "R4"}, {"i": 1, "s": "R1", "e": "R9"}, {"i": 2, "s": "R1", "e": "R2"}], "start": start})
        return [{int(r["i"]): r for r in got}]

    checks.append(_check("repair_relationship_diagnosis_read_counts_matches_and_applies_the_time_test", diag_q, diag_check,
                         lambda r: r[0][0]["na"] == 1 and r[0][0]["nb"] == 1 and all(r[0][0]["oka"]) and all(r[0][0]["okb"])
                         and r[0][1]["nb"] == 0 and r[0][2]["nb"] == 1 and r[0][2]["okb"] == [False]))
    try:
        fn.query("MATCH (n:`RepairA`) DETACH DELETE n")
    except Exception:  # noqa: BLE001 - the statement run's own cleanup deletes the whole scratch graph
        pass
    return checks




def _parse_ts(value: Any) -> Optional[Any]:
    import datetime as _dt

    if not isinstance(value, str) or not value:
        return None
    try:
        t = _dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=_dt.timezone.utc)


def _export_start(latest: Dict[str, Any]) -> Any:
    import datetime as _dt

    ts = latest.get("run_ts")
    try:
        return _dt.datetime.strptime(str(ts), "%Y%m%dT%H%M%SZ").replace(tzinfo=_dt.timezone.utc)
    except ValueError as exc:
        raise ExportFormatError(f"latest.json run_ts {ts!r} is not a start time (YYYYMMDDTHHMMSSZ)") from exc


def _plan_repair(fn: "GraphFunction", s3: Any, bucket: str, prefix: str, node_page: int, page: int,
                 exclude_ids: Optional[Iterable[str]] = None, sync_log_checked_through: Optional[str] = None) -> Dict[str, Any]:
    block, nodes_raw, rels_raw = read_export(s3, bucket, prefix)
    start = _export_start(block["latest"])
    # --- the export (truth) ---
    ex_nodes: Dict[Tuple[str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
    eid_key: Dict[str, Tuple[str, Optional[str]]] = {}
    for row in _read_ndjson_gz(nodes_raw):
        eid, labels, props = _node_fields(row)
        lk, key = _node_key(labels, props.get("record_id"), props.get("project_id"))
        eid_key[eid] = (lk, key)
        if key is not None:
            ex_nodes[(lk, key)].append({"labels": sorted(labels), "props": props,
                                         "kp": "record_id" if props.get("record_id") else "project_id"})
    ex_rels: Dict[Tuple[str, str, str, str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
    for row in _read_ndjson_gz(rels_raw):
        rtype, a, b, rprops = _rel_fields(row)
        (sl, sk), (el, ek) = eid_key.get(a, ("", None)), eid_key.get(b, ("", None))
        if sk is not None and ek is not None:
            ex_rels[(rtype, sl, sk, el, ek)].append({"props": rprops})
    # --- the loaded graph ---
    timing: Dict[str, Any] = {"calls": 0, "ms_total": 0, "ms_max_call": 0, "page": page}
    fk_nodes: Dict[Tuple[str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
    for row in _paged(fn, "MATCH (n) RETURN labels(n) AS l, n.record_id AS r, n.project_id AS p, properties(n) AS pr "
                          "ORDER BY id(n) SKIP $skip LIMIT $n", node_page, timing, "nodes"):
        lk, key = _node_key(row.get("l"), row.get("r"), row.get("p"))
        if key is not None:
            fk_nodes[(lk, key)].append({"props": row.get("pr") or {}})
    fk_rels: Dict[Tuple[str, str, str, str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
    for row in _paged(fn, "MATCH (a)-[r]->(b) RETURN type(r) AS t, labels(a) AS al, a.record_id AS ar, a.project_id AS ap, "
                          "labels(b) AS bl, b.record_id AS br, b.project_id AS bp, properties(r) AS pr ORDER BY id(r) SKIP $skip LIMIT $n",
                      page, timing, "relationships"):
        (sl, sk), (el, ek) = _node_key(row.get("al"), row.get("ar"), row.get("ap")), _node_key(row.get("bl"), row.get("br"), row.get("bp"))
        if sk is not None and ek is not None:
            fk_rels[(row["t"], sl, sk, el, ek)].append({"props": row.get("pr") or {}})

    def after_start(props: Dict[str, Any], name: str) -> Optional[bool]:
        t = _parse_ts(props.get(name))
        if t is None and name == "updated_at" and props.get("is_placeholder") is True:
            # A placeholder (graph_sync _merge_placeholder: is_placeholder true, no updated_at) is a bare node an edge write made for an end that was not
            # projected yet. Its real projection after the export start would have set updated_at >= start (the 'changed since export' branch then wins
            # first), so a placeholder still bare here is older than the export: repairable, counted as placeholder_completed.
            return False
        return None if t is None else t >= start

    cls: Dict[str, Any] = {"nodes": collections.defaultdict(lambda: collections.defaultdict(int)),
                           "relationships": collections.defaultdict(lambda: collections.defaultdict(int))}
    changed_nodes: set = set()
    node_repairs: List[Dict[str, Any]] = []
    node_creates: List[Dict[str, Any]] = []   # ENC-TSK-T85-0Y: missing, no time property: MERGE ... ON CREATE SET only
    node_updates: List[Dict[str, Any]] = []   # ENC-TSK-T85-0Y: different, no time property: planned, written only with the confirmed digest
    excluded = {str(x).strip() for x in (exclude_ids or ()) if str(x).strip()}   # nodes graph sync's log shows dual-write touched after the export start
    ids: Dict[str, List[Any]] = collections.defaultdict(list)

    def is_excluded(nk: Tuple[str, str]) -> bool:
        return f"{nk[0]}:{nk[1]}" in excluded or nk[1] in excluded

    for nk in sorted(set(ex_nodes) | set(fk_nodes)):
        e, f = ex_nodes.get(nk, []), fk_nodes.get(nk, [])
        c = cls["nodes"][nk[0]]
        tag = f"{nk[0]}:{nk[1]}"
        if len(e) > 1 or len(f) > 1:
            # a duplicate key: equal when both sides hold the same number of nodes with the same property sets, else open (never written)
            equal = len(e) == len(f) and sorted(property_digest(x["props"]) for x in e) == sorted(property_digest(x["props"]) for x in f)
            c["equal_duplicate" if equal else "ambiguous_duplicate_key"] += 1
            ids["ambiguous"].append({"id": tag, "export": len(e), "falkordb": len(f), "equal": equal})
            continue
        ex, fk = (e[0] if e else None), (f[0] if f else None)
        flags = [after_start(x["props"], "updated_at") for x in (ex, fk) if x is not None]
        if any(v is True for v in flags):
            c["changed_since_export"] += 1
            changed_nodes.add(nk)
            ids["changed_since_export"].append(tag)
            continue
        if ex is not None and fk is not None:
            if property_digest(ex["props"]) == property_digest(fk["props"]):
                c["same"] += 1
                continue
            if any(v is None for v in flags):
                ids["no_time"].append(tag)
                if is_excluded(nk):
                    c["left_out_by_id_list"] += 1   # dual-write touched it after the export start (graph sync's log): not planned
                    ids["changed_since_export"].append(tag)
                    changed_nodes.add(nk)
                    continue
                keys = (set(ex["props"]) | set(fk["props"]))
                names = sorted(k for k in keys if property_digest({k: ex["props"].get(k)}) != property_digest({k: fk["props"].get(k)}))
                plain_names = [k for k in names if not _is_vector(ex["props"].get(k)) and not _is_vector(fk["props"].get(k))]
                if not plain_names:
                    c["vector_only_difference_held"] += 1   # ENC-ISS-A23: a vector cannot be guarded, never planned alone
                    ids["held_no_time"].append(tag)
                    continue
                placeholder_in_falkordb = fk["props"].get("is_placeholder") is True and ex["props"].get("is_placeholder") is not True
                if not sync_log_checked_through and not placeholder_in_falkordb:
                    # (a placeholder in FalkorDB that the export holds as a real node has no newer values to lose: planned without the log, guarded
                    # on the values the plan read)
                    # ENC-ISS-A23: without a time property nothing tells a difference caused by a later dual-write from one the export carries; the
                    # plan holds the node unless graph sync's log was read for the whole span (exclude_ids is then its answer).
                    c["different_without_time_held"] += 1
                    ids["held_no_time"].append(tag)
                    continue
                c["different_without_time"] += 1
                ids["different"].append(tag)
                node_updates.append({"nk": nk, "ex": ex, "names": names, "fk_props": fk["props"]})
                continue
            if fk is not None and fk["props"].get("is_placeholder") is True and not fk["props"].get("updated_at"):
                c["placeholder_completed"] += 1  # counted apart: a bare placeholder gets the export's real properties
            else:
                c["different"] += 1
            ids["different"].append(tag)
            node_repairs.append({"nk": nk, "ex": ex})
        elif ex is not None:
            if any(v is None for v in flags):
                ids["no_time"].append(tag)
                if is_excluded(nk):
                    c["left_out_by_id_list"] += 1
                    ids["changed_since_export"].append(tag)
                    continue
                c["missing_without_time"] += 1
                ids["missing"].append(tag)
                node_creates.append({"nk": nk, "ex": ex})
                continue
            c["missing"] += 1
            ids["missing"].append(tag)
            node_repairs.append({"nk": nk, "ex": ex})
        else:
            c["extra_counted_not_deleted"] += 1
            ids["extra"].append(tag)
    rel_creates: List[Dict[str, Any]] = []
    rel_updates: List[Dict[str, Any]] = []
    rel_prop_only_fk: List[Dict[str, Any]] = []
    for rk in sorted(set(ex_rels) | set(fk_rels)):
        rtype, sl, sk, el, ek = rk
        c = cls["relationships"][rtype]
        e, f = ex_rels.get(rk, []), fk_rels.get(rk, [])
        ends_changed = (sl, sk) in changed_nodes or (el, ek) in changed_nodes
        ec, fc = collections.Counter(property_digest(x["props"]) for x in e), collections.Counter(property_digest(x["props"]) for x in f)
        missing_digests, extra_digests = ec - fc, fc - ec
        n_missing, n_extra = sum(missing_digests.values()), sum(extra_digests.values())
        if not n_missing and not n_extra:
            c["same"] += len(e)
            continue
        own_new = any(after_start(x["props"], "created_at") is True for x in e + f)
        if ends_changed or own_new:
            c["changed_since_export"] += max(n_missing, n_extra)
            continue
        if len(e) != len(f):
            # a count difference: create what is missing from the export; what is extra is counted only
            for x in e:
                d = property_digest(x["props"])
                if missing_digests.get(d, 0) > 0:
                    rel_creates.append({"rk": rk, "props": x["props"], "single": len(e) == 1 and len(f) == 0, "skp": ex_nodes[(sl, sk)][0]["kp"] if ex_nodes.get((sl, sk)) else "record_id",
                                        "ekp": ex_nodes[(el, ek)][0]["kp"] if ex_nodes.get((el, ek)) else "record_id"})
                    missing_digests[d] -= 1
                    c["missing"] += 1
            c["extra_counted_not_deleted"] += max(len(f) - len(e), 0)
        elif len(e) == 1 and len(f) == 1:
            # ENC-TSK-T85-0W: one edge on each side, other properties differ (weight, confidence, reason, provenance, is_inverse): the export's
            # values are set on it (the left-out flow-weight properties are not sent), only while both ends are older than the export start.
            # graph_sync projects NO updated time on a relationship edge (only weight, confidence, reason, provenance, is_inverse, created_at),
            # so an edge whose weight or confidence changed after the export start cannot be told from an old one: every planned update is
            # listed in the evidence, so each can be checked against the log before the real run.
            ex_p = {k: v for k, v in e[0]["props"].items() if k not in COMPARE_LEFT_OUT_PROPERTIES and v is not None}
            fk_p = {k: v for k, v in f[0]["props"].items() if k not in COMPARE_LEFT_OUT_PROPERTIES and v is not None}
            only_fk = sorted(k for k in fk_p if k not in ex_p)
            if only_fk:
                # SET x += never removes a property: planning a write would leave the second pass red. Counted apart, with the names.
                c["property_only_in_falkordb_not_planned"] += 1
                rel_prop_only_fk.append({"type": rtype, "start": [sl, sk], "end": [el, ek], "properties": only_fk})
            else:
                names = sorted(k for k in ex_p if canonical_value(ex_p[k]) != canonical_value(fk_p.get(k)))
                rel_updates.append({"rk": rk, "props": ex_p, "names": names, "fk": {k: fk_p[k] for k in fk_p if k in ex_p},
                                    "skp": ex_nodes[(sl, sk)][0]["kp"] if ex_nodes.get((sl, sk)) else "record_id",
                                    "ekp": ex_nodes[(el, ek)][0]["kp"] if ex_nodes.get((el, ek)) else "record_id"})
                c["property_updated_from_export"] += 1
        else:
            c["property_differences_counted_not_repaired"] += n_missing  # several edges of the type between the ends: counted only
    # relationships whose end node is not in FalkorDB yet: their write matches nothing until the node exists; the nodes are written first, so they follow in the same run
    absent = {nk for nk in ex_nodes if nk not in fk_nodes}
    waiting = [{"type": u["rk"][0], "start": [u["rk"][1], u["rk"][2]], "end": [u["rk"][3], u["rk"][4]]}
               for u in rel_creates if (u["rk"][1], u["rk"][2]) in absent or (u["rk"][3], u["rk"][4]) in absent]
    return {"block": block, "start": start, "cls": cls, "node_repairs": node_repairs, "node_creates": node_creates, "node_updates": node_updates,
            "rel_creates": rel_creates, "rel_updates": rel_updates, "rel_prop_only_fk": rel_prop_only_fk, "timing": timing,
            "changed_since_export": {"nodes": len(changed_nodes)}, "ids": {k: v for k, v in ids.items()}, "waiting_rels": waiting,
            "excluded_ids": sorted(excluded)}


def start19_of(start: Any) -> str:
    return start.strftime("%Y-%m-%dT%H:%M:%S")


def _held_nodes(cls: Dict[str, Any]) -> int:
    """ENC-ISS-A23: nodes the plan holds (a difference without a time property whose live-write question is open, or a vector-only difference):
    in no list the pass check reads, yet the two graphs still differ there."""
    t = _repair_totals(cls)["nodes"]
    return int(t.get("different_without_time_held", 0)) + int(t.get("vector_only_difference_held", 0))


def _repair_totals(cls: Dict[str, Any]) -> Dict[str, Dict[str, int]]:
    out: Dict[str, Dict[str, int]] = {}
    for part in ("nodes", "relationships"):
        t: Dict[str, int] = collections.defaultdict(int)
        for v in cls[part].values():
            for k, n in v.items():
                t[k] += n
        out[part] = dict(sorted(t.items()))
    return out


def repair_from_export(fn: "GraphFunction", s3: Any, bucket: str, prefix: str, run_id: str, apply: bool = False,
                       page: int = COMPARE_PAGE, node_page: int = COMPARE_NODE_PAGE, switch_time: Optional[str] = None,
                       updates_digest: Optional[str] = None, exclude_ids: Optional[Iterable[str]] = None,
                       sync_log_checked_through: Optional[str] = None, flow_weights: bool = False) -> Dict[str, Any]:
    """flow_weights (ENC-TSK-T87-0M): off by default. True runs ONLY the flow-weight repair (repair_flow_weights) and no other repair."""
    if flow_weights:
        return repair_flow_weights(fn, s3, bucket, prefix, run_id, apply=apply, page=page, node_page=node_page)
    return _repair_from_export(fn, s3, bucket, prefix, run_id, apply, page, node_page, switch_time, updates_digest, exclude_ids,
                               sync_log_checked_through)


def _repair_from_export(fn: "GraphFunction", s3: Any, bucket: str, prefix: str, run_id: str, apply: bool = False,
                        page: int = COMPARE_PAGE, node_page: int = COMPARE_NODE_PAGE, switch_time: Optional[str] = None,
                        updates_digest: Optional[str] = None, exclude_ids: Optional[Iterable[str]] = None,
                        sync_log_checked_through: Optional[str] = None) -> Dict[str, Any]:
    """exclude_ids (ENC-TSK-T85-0Y): ids of nodes without a time property that graph sync's log shows dual-write touched after the export start
    ("Label:key" or the bare key): they are left out of the plan, like a node changed since the export.
    updates_digest (ENC-TSK-T85-0W, 0Y): the digest a dry run printed for its planned property updates, relationship and node updates together. Empty: a writing run writes NO property
    update (reports them as not confirmed) and does the rest. Given: it must equal this run's own digest, checked before the first write of any
    kind, and it is refused when the plan holds more updates than the evidence lists (nobody can have checked the whole list).
    switch_time: when dual-write was switched on. A REAL run needs it and refuses an export that STARTED earlier: that export does not
    hold what dual-write carried, so repairing from it would write old values over new ones the repair cannot see."""
    if apply and not switch_time:
        raise EmptyRefused("a repair that writes needs the switch time (when dual-write was switched on): --switch-time")
    switch = parse_switch_time(switch_time) if switch_time else None
    plan = _plan_repair(fn, s3, bucket, prefix, node_page, page, exclude_ids, sync_log_checked_through)
    if sync_log_checked_through:
        # ENC-ISS-A23: the claim "graph sync's log was read" must be a time at or after the export start; anything else cannot cover the span
        read_to = parse_switch_time(sync_log_checked_through)
        if read_to < plan["start"]:
            raise EmptyRefused(f"sync_log_checked_through {read_to.isoformat()} is before the export start {plan['start'].isoformat()}: "
                               "the log read cannot cover the span since the export started; nothing was written")
    if apply and plan["start"] < switch:
        raise EmptyRefused(f"the export started {plan['start'].isoformat()}, before dual-write was switched on ({switch.isoformat()}): "
                           "a repair from it is refused; use the first export that starts after the switch")
    own_digest = updates_digest_all(plan["rel_updates"], plan["node_updates"])
    if apply and updates_digest:
        if len(plan["rel_updates"]) > REL_UPDATE_LIST_MAX or len(plan["node_updates"]) > NODE_UPDATE_LIST_MAX:
            raise EmptyRefused(f"the plan holds {len(plan['rel_updates'])} relationship and {len(plan['node_updates'])} node property updates, more than the "
                               f"{REL_UPDATE_LIST_MAX} and {NODE_UPDATE_LIST_MAX} the evidence lists: "
                               "nobody can have checked the whole list, so a digest is refused; nothing was written")
        if updates_digest.strip().lower() != own_digest:
            raise EmptyRefused("the property updates planned now are not the ones the dry run's digest stands for "
                               f"(dry run {updates_digest.strip().lower()[:16]}..., now {own_digest[:16]}...); nothing was written, run the dry run again")
    ev: Dict[str, Any] = {"command": "repair-from-export", "run_id": run_id, "graph": fn.graph, "apply": apply,
                          "export_started": plan["start"].isoformat(), "export_latest": plan["block"].get("latest"),
                          "switch_time": switch.isoformat() if switch else None,
                          "export_starts_after_switch": (plan["start"] >= switch) if switch else None,
                          "per_label": {k: dict(sorted(v.items())) for k, v in sorted(plan["cls"]["nodes"].items())},
                          "per_type": {k: dict(sorted(v.items())) for k, v in sorted(plan["cls"]["relationships"].items())},
                          "totals": _repair_totals(plan["cls"]), "would_write": {"nodes": len(plan["node_repairs"]),
                                                                                  "relationships": len(plan["rel_creates"])},
                          "relationship_property_updates": {
                              "would_write": len(plan["rel_updates"]),
                              "planned": [{"type": u["rk"][0], "start": [u["rk"][1], u["rk"][2]], "end": [u["rk"][3], u["rk"][4]], "differing_properties": u["names"],
                                           "values": {k: {"export": u["props"].get(k), "falkordb": u["fk"].get(k)} for k in u["names"]
                                                      if isinstance(u["props"].get(k), (int, float, bool)) and (u["fk"].get(k) is None or isinstance(u["fk"].get(k), (int, float, bool)))}}
                                          for u in plan["rel_updates"][:REL_UPDATE_LIST_MAX]],
                              "planned_total": len(plan["rel_updates"]), "listed_max": REL_UPDATE_LIST_MAX,
                              "digest": own_digest, "digest_usable": len(plan["rel_updates"]) <= REL_UPDATE_LIST_MAX,
                              "confirmed": bool(apply and updates_digest),
                              "property_only_in_falkordb_not_planned": {"total": len(plan["rel_prop_only_fk"]),
                                                                        "listed": plan["rel_prop_only_fk"][:REL_UPDATE_LIST_MAX]}},
                          "known_open_differences": {"edges_with_a_property_only_in_falkordb": len(plan["rel_prop_only_fk"])},
                          # ENC-TSK-T85-0Y: nodes without a time property
                          "would_write_without_time": {"nodes_created": len(plan["node_creates"]), "node_updates": len(plan["node_updates"])},
                          "held_nodes": _held_nodes(plan["cls"]),
                          "node_property_updates": {
                              "would_write": len(plan["node_updates"]),
                              "planned": [{"id": f"{u['nk'][0]}:{u['nk'][1]}", "differing_properties": u["names"],
                                           "values": {k: {"export": u["ex"]["props"].get(k), "falkordb": u["fk_props"].get(k)} for k in u["names"]
                                                      if not _is_vector(u["ex"]["props"].get(k)) and not _is_vector(u["fk_props"].get(k))
                                                      and isinstance(u["ex"]["props"].get(k), (int, float, bool, str, type(None)))
                                                      and isinstance(u["fk_props"].get(k), (int, float, bool, str, type(None)))}}
                                          for u in plan["node_updates"][:NODE_UPDATE_LIST_MAX]],
                              "planned_total": len(plan["node_updates"]), "listed_max": NODE_UPDATE_LIST_MAX,
                              "digest": own_digest, "digest_usable": len(plan["node_updates"]) <= NODE_UPDATE_LIST_MAX,
                              "confirmed": bool(apply and updates_digest),
                              "note": "one digest for the relationship and the node updates together (the same value as relationship_property_updates.digest); "
                                      "a node whose differing property changed between this plan and the write is held back by the write itself"},
                          "ids": {cls_name: {"total": len(items), "listed": items[:ID_LIST_MAX]} for cls_name, items in sorted(plan["ids"].items())},
                          "ids_listed_max": ID_LIST_MAX, "left_out_by_id_list": plan["excluded_ids"],
                          "relationships_following_missing_nodes": {"total": len(plan["waiting_rels"]), "listed": plan["waiting_rels"][:ID_LIST_MAX],
                                                                    "note": "their end node is not in FalkorDB yet: they stay missing until it exists; the nodes are written first, so a writing run "
                                                                            "creates them in the same run"},
                          "relationship_write_diagnosis": _diagnosis_evidence(diagnose_relationships(fn, plan["rel_creates"], start19_of(plan["start"]), plan["start"])),
                          "deletes": 0, "timing": plan["timing"],
                          "rules": "export = truth; changed after the export START (nodes: updated_at; relationships: an end node changed, or created_at) "
                                   "is reported, not repaired; extra is counted, never deleted; no time property = not repaired; the flow-weight properties "
                                   "(flow_weight, last_watermark_epoch_ms, last_refresh) never make a node 'different' (the comparison counts them apart), "
                                   "the digest covers the export's values and FalkorDB's present values for every planned update, but the seconds between this run's plan and its "
                                   "write stay open (the time condition on both end nodes in the write is the only check there), "
                                   "a node without a time property: MISSING = created by MERGE ... ON CREATE SET only (an existing node is never changed), DIFFERENT = planned with "
                                   "its differing property names and both sides' values in the digest, written only with the confirmed digest and only while each "
                                   "differing property still holds the planned value, left out when listed in exclude_ids (dual-write touched it after the export start); "
                                   "an existing relationship is never rewritten EXCEPT a single edge whose non-flow properties differ (relationship_property_updates, "
                                   "listed with its differing property names; graph_sync projects no updated time on an edge, so an edge changed after the "
                                   "export start looks old: check the list against the log), a relationship created because it was MISSING "
                                   "carries the export's flow_weight, and a node repaired for another reason is written with ALL the export's properties, "
                                   "those three included"}
    if not apply:
        ev["passed"] = None
        return ev
    # nodes first (MERGE by key, properties replaced by the export's), then the relationships that are missing
    groups: Dict[Tuple[Tuple[str, ...], str, Tuple[str, ...]], List[Dict[str, Any]]] = collections.defaultdict(list)
    for item in plan["node_repairs"]:
        ex = item["ex"]
        plain, vecs = _split_vectors(ex["props"])
        groups[(tuple(ex["labels"]), ex["kp"], tuple(sorted(vecs)))].append({"k": ex["props"].get(ex["kp"]), "props": plain, "vecs": vecs})
    written_nodes = held_nodes = held_rels = written_rels = merged_rels = 0
    start19 = start19_of(plan["start"])  # seconds, UTC: graph_sync stamps updated_at in UTC
    for (labels, kp, vec_keys), rows in groups.items():
        label_expr = ":".join(_ident(x) for x in labels)
        for chunk in _batches(rows, REPAIR_BATCH):
            # the time condition is IN the write: a node that dual-write made newer between the read and now keeps its values
            res = fn.query(repair_node_cypher(label_expr, kp, vec_keys), {"rows": chunk, "start": start19})
            w = int(res[0]["w"]) if res else 0
            written_nodes += w
            held_nodes += len(chunk) - w
    # ENC-TSK-T85-0Y: nodes without a time property. Created ones first (the relationships below may wait for them), updates only with the digest.
    cgroups: Dict[Tuple[Tuple[str, ...], str, Tuple[str, ...]], List[Dict[str, Any]]] = collections.defaultdict(list)
    for item in plan["node_creates"]:
        ex = item["ex"]
        plain, vecs = _split_vectors(ex["props"])
        cgroups[(tuple(ex["labels"]), ex["kp"], tuple(sorted(vecs)))].append({"k": ex["props"].get(ex["kp"]), "props": plain, "vecs": vecs})
    created_no_time = existed_no_time = 0
    for (labels, kp, vec_keys), rows in cgroups.items():
        label_expr = ":".join(_ident(x) for x in labels)
        for chunk in _batches(rows, REPAIR_BATCH):
            res = fn.query(repair_node_create_cypher(label_expr, kp, vec_keys), {"rows": chunk})
            w = int(res[0]["w"]) if res else 0
            created_no_time += w
            existed_no_time += len(chunk) - w   # there by the time of the write: matched, not changed
    ngroups: Dict[Tuple[Tuple[str, ...], str, Tuple[str, ...], Tuple[str, ...]], List[Dict[str, Any]]] = collections.defaultdict(list)
    for item in (plan["node_updates"] if updates_digest else []):   # no confirmed digest: no node update is written
        ex = item["ex"]
        # ENC-ISS-A23: only a vector that DIFFERS is set (the export's vector must not overwrite one that does not differ)
        vecs = {k: ex["props"][k] for k in item["names"] if _is_vector(ex["props"].get(k))}
        names = tuple(k for k in item["names"] if not _is_vector(ex["props"].get(k)) and not _is_vector(item["fk_props"].get(k)))
        ngroups[(tuple(ex["labels"]), ex["kp"], names, tuple(sorted(vecs)))].append(
            {"k": ex["props"].get(ex["kp"]), "ex": {k: ex["props"].get(k) for k in names}, "vecs": vecs,
             "fk": {k: item["fk_props"].get(k) for k in names}})
    updated_no_time = held_no_time = 0
    for (labels, kp, names, vec_keys), rows in ngroups.items():
        label_expr = ":".join(_ident(x) for x in labels)
        for chunk in _batches(rows, REPAIR_BATCH):
            res = fn.query(repair_node_update_cypher(label_expr, kp, names, vec_keys), {"rows": chunk})
            w = int(res[0]["w"]) if res else 0
            updated_no_time += w
            held_no_time += len(chunk) - w
    if not updates_digest:
        ev["node_property_updates"]["not_confirmed"] = len(plan["node_updates"])
    ev["node_property_updates"]["written"] = updated_no_time
    ev["node_property_updates"]["held_back"] = held_no_time
    rgroups: Dict[Tuple[str, str, str, str, str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
    for item in plan["rel_creates"]:
        rtype, sl, sk, el, ek = item["rk"]
        rgroups[(rtype, sl, item["skp"], el, item["ekp"], "merge" if item["single"] else "create")].append(
            {"s": sk, "e": ek, "props": item["props"]})
    for (rtype, sl, skp, el, ekp, how), rows in rgroups.items():
        for chunk in _batches(rows, REPAIR_BATCH):
            res = fn.query(repair_rel_cypher(sl, skp, el, ekp, rtype, how), {"rows": chunk, "start": start19})
            w = int(res[0]["w"]) if res else 0
            if how == "merge":
                merged_rels += w  # the statement cannot tell a matched edge from a created one
            else:
                written_rels += w
            held_rels += len(chunk) - w
    ugroups: Dict[Tuple[str, str, str, str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
    for item in (plan["rel_updates"] if updates_digest else []):  # no confirmed digest: no property update is written
        rtype, sl, sk, el, ek = item["rk"]
        ugroups[(rtype, sl, item["skp"], el, item["ekp"])].append({"s": sk, "e": ek, "props": item["props"]})
    updated_rels = held_updates = 0
    for (rtype, sl, skp, el, ekp), rows in ugroups.items():
        for chunk in _batches(rows, REPAIR_BATCH):
            res = fn.query(repair_rel_update_cypher(sl, skp, el, ekp, rtype), {"rows": chunk, "start": start19})
            w = int(res[0]["w"]) if res else 0
            updated_rels += w
            held_updates += len(chunk) - w
    if not updates_digest:
        ev["relationship_property_updates"]["not_confirmed"] = len(plan["rel_updates"])
    ev["relationship_property_updates"]["written"] = updated_rels
    ev["relationship_property_updates"]["held_back"] = held_updates
    ev["written"] = {"nodes": written_nodes, "relationships": written_rels, "single_edges_matched_or_created": merged_rels,
                     "nodes_created_without_time": created_no_time, "nodes_without_time_already_there": existed_no_time}
    ev["changed_while_repairing"] = {"nodes": held_nodes, "relationships": held_rels}  # held back by the time condition in the write itself
    after = _plan_repair(fn, s3, bucket, prefix, node_page, page, exclude_ids, sync_log_checked_through)
    ev["after"] = {"totals": _repair_totals(after["cls"]), "would_write": {"nodes": len(after["node_repairs"]),
                                                                           "relationships": len(after["rel_creates"])}}
    ev["after"]["relationship_property_updates"] = len(after["rel_updates"])
    ev["after"]["without_time"] = {"nodes_to_create": len(after["node_creates"]), "node_updates": len(after["node_updates"])}
    ev["after"]["per_label"] = {k: dict(sorted(v.items())) for k, v in sorted(after["cls"]["nodes"].items())}
    ev["after"]["per_type"] = {k: dict(sorted(v.items())) for k, v in sorted(after["cls"]["relationships"].items())}
    ev["after"]["ids"] = {k: {"total": len(v), "listed": v[:ID_LIST_MAX]} for k, v in sorted(after["ids"].items())}
    # every relationship the write did not write, with the reason (end not found, several matches, held by the time test with the raw values)
    not_written = _diagnosis_evidence(diagnose_relationships(fn, after["rel_creates"], start19, plan["start"]))
    ev["relationship_rows_not_written"] = not_written
    ev["changed_while_repairing"]["relationships_held_by_time"] = not_written["by_reason"].get("held_by_time", 0)
    ev["changed_while_repairing"]["relationships_not_matched"] = (not_written["by_reason"].get("end_not_found", 0) + not_written["by_reason"].get("several_matches", 0))
    held = _held_nodes(after["cls"])
    ev["after"]["held_nodes"] = held
    ev["passed"] = (not after["node_repairs"] and not after["rel_creates"] and not after["rel_updates"]
                    and not after["node_creates"] and not after["node_updates"] and held == 0)   # ENC-ISS-A23: held nodes still differ
    return ev



# repair-from-export --flow-weights (ENC-TSK-T87-0M): the flow_weight of existing relationships, and the flow_weight_refresh watermark and last_refresh
# with it, are set to the export's values. Off by default; a dry run (the default) prints the counts and writes nothing. It touches no other
# property, creates and deletes nothing. Why it exists: the graph was loaded from an export that Neo4j's later flow-weight refresh superseded; the
# ordinary repair leaves flow_weight alone (COMPARE_LEFT_OUT_PROPERTIES).
# REFUSED when a refresh cycle has run since the export (the graph's watermark is NEWER than the export's): the export's weights would be OLD.
# A write arriving during the run: every edge is written with a compare-and-set against the value the plan read (x.flow_weight = old), so an edge
# that a reinforcement, a decay or a refresh changed after the plan is HELD BACK and counted, never overwritten; the watermark is set last and only
# while the graph's watermark is still not newer than the export's (a refresh that ran during the run keeps its own). A weight the plan could not
# pair one to one (an edge repeated between the same two nodes, or missing on one side) is counted and not written.
# The refresh keeps its watermark on the GdsProjectionMeta node whose name is flow_weight_refresh (FLOW_WEIGHT_META_LABEL and FLOW_WEIGHT_META_NAME in
# graph_query_api/flow_weight_refresh.py; a test reads both from that file). The label holds at least one other marker (the GDS projection's), so
# EVERY place selects by label AND name: the first node of the label is not the watermark.
FLOW_META_LABEL = "GdsProjectionMeta"
FLOW_META_NAME = "flow_weight_refresh"
FLOW_META_NODE = f"(m:{FLOW_META_LABEL} {{name: '{FLOW_META_NAME}'}})"
FLOW_META_READ = (f"MATCH {FLOW_META_NODE} RETURN m.last_watermark_epoch_ms AS wm, m.last_refresh AS lr, m.pending_cycle_epoch_ms AS pc")
# A refresh cycle sets pending_cycle_epoch_ms FIRST, then decays the weights, and moves the watermark LAST (graph_query_api/flow_weight_refresh.py):
# a pending marker newer than the watermark means a cycle is in progress. The write statements below hold this condition IN themselves.
FLOW_NOT_PENDING = "(m.pending_cycle_epoch_ms IS NULL OR m.pending_cycle_epoch_ms <= m.last_watermark_epoch_ms)"
FLOW_META_SET = (f"MATCH {FLOW_META_NODE} WHERE (m.last_watermark_epoch_ms IS NULL OR m.last_watermark_epoch_ms <= $wm) AND {FLOW_NOT_PENDING} "
                 "SET m.last_watermark_epoch_ms = $wm, m.last_refresh = $lr RETURN count(m) AS w")
# The weights are compared at the level canonical_value trusts the engines' numbers (12 significant digits): a relative tolerance of 1e-11
# (a value rounded to 12 digits is within 5e-12 of the original, 15 digits within 5e-15). An exact comparison would hold back every row if the
# engine returned fewer digits than it stores.
FLOW_TOLERANCE = 1e-11
FLOW_REL_READ = ("MATCH (a)-[r]->(b) RETURN type(r) AS t, labels(a) AS al, a.record_id AS ar, a.project_id AS ap, "
                 "labels(b) AS bl, b.record_id AS br, b.project_id AS bp, r.flow_weight AS w, id(r) AS rid ORDER BY id(r) SKIP $skip LIMIT $n")


def repair_flow_weight_cypher(sl: str, skp: str, el: str, ekp: str, rtype: str, by_id: bool = False) -> str:
    """Compare-and-set: the weight is written only where the edge still holds the value the plan read ($old, within FLOW_TOLERANCE relative, or none
    when it had none) and only while no refresh cycle is pending. by_id: the relationship is also addressed by its own id (r.id), for the edges
    repeated between the same two nodes, where the two ends do not name one relationship; an id that no longer belongs to that edge matches nothing."""
    where = ("(x.flow_weight IS NULL AND r.old IS NULL) OR (r.old IS NOT NULL AND x.flow_weight IS NOT NULL "
             "AND abs(x.flow_weight - r.old) <= $tol * abs(r.old))")
    if by_id:
        where = f"id(x) = r.id AND ({where})"
    return (f"MATCH {FLOW_META_NODE} WHERE {FLOW_NOT_PENDING} WITH m UNWIND $rows AS r "
            f"MATCH (a:{':'.join(_ident(x) for x in sl.split(':'))} {{{_ident(skp)}: r.s}})-[x:{_ident(rtype)}]->"
            f"(b:{':'.join(_ident(x) for x in el.split(':'))} {{{_ident(ekp)}: r.e}}) "
            f"WHERE {where} "
            f"SET x.flow_weight = r.new RETURN count(x) AS w")


def _num(v: Any) -> Optional[float]:
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _epoch_ms(v: Any) -> Optional[int]:
    """A watermark or refresh time as epoch milliseconds: a number as it is, an ISO time converted (FalkorDB holds no datetime; the plane's own form
    sets both properties to the epoch milliseconds, graph_query_api/falkordb_forms.py WATERMARK_FALKORDB_SET)."""
    n = _num(v)
    if n is not None:
        return int(n)
    t = _parse_ts(v)
    return int(t.timestamp() * 1000) if t is not None else None


def _plan_flow_weights(fn: "GraphFunction", s3: Any, bucket: str, prefix: str, page: int, node_page: int) -> Dict[str, Any]:
    block, nodes_raw, rels_raw = read_export(s3, bucket, prefix)
    start = _export_start(block["latest"])
    eid_key: Dict[str, Tuple[str, Optional[str]]] = {}
    kp_of: Dict[Tuple[str, str], str] = {}
    ex_meta: Optional[Dict[str, Any]] = None
    for row in _read_ndjson_gz(nodes_raw):
        eid, labels, props = _node_fields(row)
        lk, key = _node_key(labels, props.get("record_id"), props.get("project_id"))
        eid_key[eid] = (lk, key)
        if key is not None:
            kp_of[(lk, key)] = "record_id" if props.get("record_id") else "project_id"
        if FLOW_META_LABEL in labels and props.get("name") == FLOW_META_NAME and ex_meta is None:
            ex_meta = props
    ex_w: Dict[Tuple[str, str, str, str, str], List[Optional[float]]] = collections.defaultdict(list)
    for row in _read_ndjson_gz(rels_raw):
        rtype, a, b, rprops = _rel_fields(row)
        (sl, sk), (el, ek) = eid_key.get(a, ("", None)), eid_key.get(b, ("", None))
        if sk is not None and ek is not None:
            ex_w[(rtype, sl, sk, el, ek)].append(_num(rprops.get("flow_weight")))
    timing: Dict[str, Any] = {"calls": 0, "ms_total": 0, "ms_max_call": 0, "page": page}
    fk_w: Dict[Tuple[str, str, str, str, str], List[Optional[float]]] = collections.defaultdict(list)
    fk_id: Dict[Tuple[str, str, str, str, str], List[Any]] = collections.defaultdict(list)
    for row in _paged(fn, FLOW_REL_READ, page, timing, "relationships"):
        (sl, sk), (el, ek) = _node_key(row.get("al"), row.get("ar"), row.get("ap")), _node_key(row.get("bl"), row.get("br"), row.get("bp"))
        if sk is not None and ek is not None:
            fk_w[(row["t"], sl, sk, el, ek)].append(_num(row.get("w")))
            fk_id[(row["t"], sl, sk, el, ek)].append(row.get("rid"))
    counts: Dict[str, int] = collections.defaultdict(int)
    per_type: Dict[str, Dict[str, int]] = collections.defaultdict(lambda: collections.defaultdict(int))
    updates: List[Dict[str, Any]] = []
    repeated: List[Dict[str, Any]] = []
    for rk in sorted(set(ex_w) | set(fk_w)):
        e, f = ex_w.get(rk), fk_w.get(rk)
        t = per_type[rk[0]]
        if e is None:
            counts["only_in_falkordb"] += 1
            t["only_in_falkordb"] += 1
            continue
        if f is None:
            counts["not_in_falkordb"] += 1
            t["not_in_falkordb"] += 1
            continue
        if len(e) != 1 or len(f) != 1:
            repeated.append({"edge_type": rk[0], "export_values": [repr(x) for x in e], "falkordb_values": [repr(x) for x in f]})
            ids = fk_id.get(rk, [])
            if len(e) != len(f):
                # the two sides hold a different number of edges between these two nodes: which edge is which cannot be told, nothing is written
                counts["repeated_edge_count_differs"] += 1
                t["repeated_edge_count_differs"] += 1
                continue
            if any(x is None for x in e) or any(x is None for x in ids) or len(ids) != len(f):
                counts["repeated_edge_not_written"] += 1     # no weight in the export, or the engine gave no id: an edge that cannot be addressed
                t["repeated_edge_not_written"] += 1
                continue
            # the same number of edges on both sides: pair them in sorted value order (as the comparison does; all-equal export values make the
            # pairing irrelevant) and write each relationship by its OWN id with the same compare-and-set as the single edges
            counts["repeated_edges_paired"] += 1
            t["repeated_edges_paired"] += 1
            graph_side = sorted(zip(f, ids), key=lambda p: (p[0] is None, p[0] if p[0] is not None else 0.0))
            for new_v, (old_v, rid) in zip(sorted(e), graph_side):
                if old_v is not None and canonical_value(old_v) == canonical_value(new_v):
                    counts["equal"] += 1
                    t["equal"] += 1
                    continue
                if old_v is not None and _within_tolerance(old_v, new_v):
                    # the same tolerance as the single edges and as the comparison: equal, and counted as equal only by it
                    for c in (counts, t):
                        c["equal"] += 1
                        c["equal_by_tolerance_only"] += 1
                    continue
                key2 = "to_set_where_falkordb_has_none" if old_v is None else "to_change"
                counts[key2] += 1
                t[key2] += 1
                updates.append({"rk": rk, "skp": kp_of.get((rk[1], rk[2]), "record_id"), "ekp": kp_of.get((rk[3], rk[4]), "record_id"),
                                "old": old_v, "new": new_v, "rid": rid})
            continue
        new, old = e[0], f[0]
        if new is None:
            counts["export_has_no_weight"] += 1
            t["export_has_no_weight"] += 1
            continue
        if old is not None and canonical_value(old) == canonical_value(new):
            counts["equal"] += 1
            t["equal"] += 1
            continue
        if old is not None and _within_tolerance(old, new):
            # the same tolerance as the write: not a change, counted so the evidence shows how many are equal only by it
            counts["equal"] += 1
            t["equal"] += 1
            counts["equal_by_tolerance_only"] += 1
            t["equal_by_tolerance_only"] += 1
            continue
        key = "to_set_where_falkordb_has_none" if old is None else "to_change"
        counts[key] += 1
        t[key] += 1
        updates.append({"rk": rk, "skp": kp_of.get((rk[1], rk[2]), "record_id"), "ekp": kp_of.get((rk[3], rk[4]), "record_id"), "old": old, "new": new})
    meta_rows = fn.query(FLOW_META_READ)
    return {"start": start, "block": block, "ex_meta": ex_meta, "fk_meta": (meta_rows[0] if meta_rows else None), "meta_rows": len(meta_rows),
            "counts": dict(counts), "per_type": {k: dict(sorted(v.items())) for k, v in sorted(per_type.items())}, "updates": updates, "timing": timing,
            "repeated": repeated}


def _flow_evidence(plan: Dict[str, Any]) -> Dict[str, Any]:
    """The differing flow weights of a plan (up to FLOW_EVIDENCE_MAX), both values as repr (17 digits) and their relative difference, and the repeated
    edges that are not written with every value of both sides. Values and edge types only: no record ids, no titles."""
    listed = [{"edge_type": u["rk"][0], "falkordb_value": repr(u["old"]), "export_value": repr(u["new"]), "relative_difference": _rel_diff(u["old"], u["new"])}
              for u in plan["updates"][:FLOW_EVIDENCE_MAX]]
    return {"differing_listed": listed, "differing_total": len(plan["updates"]),
            "repeated_edges_listed": plan["repeated"][:FLOW_EVIDENCE_MAX], "repeated_edges_total": len(plan["repeated"]),
            "listed_note": "values as repr (17 digits) of what each engine returned; edge type and values only, no record ids"}


def _flow_refusal(plan: Dict[str, Any]) -> Optional[str]:
    """The reason a flow-weight repair is refused (None when it may go on)."""
    em, fm = plan["ex_meta"], plan["fk_meta"]
    if em is None:
        return "the export holds no flow_weight_refresh marker (a GdsProjectionMeta node named flow_weight_refresh): its refresh watermark is unknown, so a refresh cycle since the export cannot be ruled out"
    ewm = _epoch_ms(em.get("last_watermark_epoch_ms"))
    if ewm is None:
        return "the export's flow_weight_refresh marker has no usable last_watermark_epoch_ms"
    epc = _epoch_ms(em.get("pending_cycle_epoch_ms"))
    if epc is not None and epc > ewm:
        return (f"the export was taken in the middle of a refresh cycle: its pending_cycle_epoch_ms {epc} is newer than its watermark {ewm}, "
                "so some of its weights are already decayed and some are not, nothing written")
    if plan["meta_rows"] != 1 or fm is None:
        return f"the graph holds {plan['meta_rows']} flow_weight_refresh marker nodes (one is needed): nothing to set the watermark on, nothing written"
    gwm = _epoch_ms(fm.get("wm"))
    gpc = _epoch_ms(fm.get("pc"))
    if gpc is not None and (gwm is None or gpc > gwm):
        return (f"a refresh cycle is in progress on the graph: pending_cycle_epoch_ms {gpc} is newer than the watermark {gwm}; "
                "the weights are being decayed now, nothing written")
    if gwm is not None and gwm > ewm:
        return (f"a refresh cycle has run since the export: the graph's flow_weight_refresh watermark {gwm} is newer than the export's {ewm}; "
                "the export's weights are older than the graph's, nothing written")
    return None


def repair_flow_weights(fn: "GraphFunction", s3: Any, bucket: str, prefix: str, run_id: str, apply: bool = False,
                        page: int = COMPARE_PAGE, node_page: int = COMPARE_NODE_PAGE) -> Dict[str, Any]:
    plan = _plan_flow_weights(fn, s3, bucket, prefix, page, node_page)
    refusal = _flow_refusal(plan)
    em, fm = plan["ex_meta"] or {}, plan["fk_meta"] or {}
    ewm = _epoch_ms(em.get("last_watermark_epoch_ms"))
    elr = _epoch_ms(em.get("last_refresh"))
    elr = elr if elr is not None else ewm
    bins: Dict[str, int] = {name: 0 for _u, name in FLOW_RATIO_BINS}
    for u in plan["updates"]:
        if u["old"] is not None and u["new"] > 0:
            bins[_ratio_bin(u["old"] / u["new"])] += 1   # FalkorDB value / export value
    ev: Dict[str, Any] = {"command": "repair-from-export", "mode": "flow-weights", "run_id": run_id, "graph": fn.graph, "apply": apply,
                          "export_started": plan["start"].isoformat(), "export_latest": plan["block"].get("latest"),
                          "counts": plan["counts"], "per_type": plan["per_type"], "would_set": len(plan["updates"]),
                          "ratio_falkordb_over_export_of_the_planned": {"bins": bins, "note": "information only; the expected ratio is about 1.25 (mu 0.2), unproven"},
                          "watermark": {"export": ewm, "graph": _epoch_ms(fm.get("wm")), "would_set_last_watermark_epoch_ms": ewm,
                                        "would_set_last_refresh": elr},
                          "evidence": _flow_evidence(plan),
                          "refused": refusal, "deletes": 0, "creates": 0, "other_properties_touched": 0, "timing": plan["timing"],
                          "tolerance": {"kind": "relative", "value": FLOW_TOLERANCE, "level": "12 significant digits, the level canonical_value trusts; "
                                                                                          "|graph value - value read by the plan| <= value * tolerance"},
                          "rules": "export = truth for flow_weight only; sets flow_weight on EXISTING relationships paired one to one (same type and ends, "
                                   "one edge on each side), and last_watermark_epoch_ms and last_refresh of the one flow_weight_refresh marker node; creates and deletes "
                                   "nothing; refused when the graph's watermark is newer than the export's (a refresh cycle ran since). Against a write arriving "
                                   "during the run: each edge is written only while it still holds the value the plan read (within the relative tolerance above; an edge a "
                                   "reinforcement, decay or refresh changed meanwhile is held back and counted), only while no refresh cycle is pending "
                                   "(pending_cycle_epoch_ms newer than the watermark: refused before the first write, read twice, and checked inside every write "
                                   "statement), and the watermark is set last, only while the graph's is not newer and no cycle is pending."}
    if not apply:
        ev["passed"] = None
        return ev
    if refusal:
        raise EmptyRefused(refusal)
    # read the graph's meta again directly before the first write: a cycle that started after the plan was read is refused here, and the write
    # statements check it once more inside themselves (a cycle that starts between this read and a statement holds that statement back)
    fresh_rows = fn.query(FLOW_META_READ)
    again = _flow_refusal(dict(plan, fk_meta=(fresh_rows[0] if fresh_rows else None), meta_rows=len(fresh_rows)))
    if again:
        raise EmptyRefused(again + " (read again directly before the first write)")
    groups: Dict[Tuple[str, str, str, str, str, bool], List[Dict[str, Any]]] = collections.defaultdict(list)
    for u in plan["updates"]:
        rtype, sl, sk, el, ek = u["rk"]
        row_ = {"s": sk, "e": ek, "old": u["old"], "new": u["new"]}
        if u.get("rid") is not None:
            row_["id"] = u["rid"]
        groups[(rtype, sl, u["skp"], el, u["ekp"], u.get("rid") is not None)].append(row_)
    written = held = 0
    for (rtype, sl, skp, el, ekp, by_id), rows in groups.items():
        for chunk in _batches(rows, REPAIR_BATCH):
            res = fn.query(repair_flow_weight_cypher(sl, skp, el, ekp, rtype, by_id), {"rows": chunk, "tol": FLOW_TOLERANCE})
            w = int(res[0]["w"]) if res else 0
            written += w
            held += len(chunk) - w
    meta_res = fn.query(FLOW_META_SET, {"wm": ewm, "lr": elr})
    meta_written = int(meta_res[0]["w"]) if meta_res else 0
    ev["written"] = {"flow_weight": written, "flow_weight_meta": meta_written}
    ev["held_back_changed_since_the_plan"] = held
    ev["refresh_ran_during_the_run"] = bool(meta_written == 0)
    after = _plan_flow_weights(fn, s3, bucket, prefix, page, node_page)
    ev["after"] = {"counts": after["counts"], "would_set": len(after["updates"]), "graph_watermark": _epoch_ms((after["fk_meta"] or {}).get("wm")),
                   "evidence": _flow_evidence(after)}
    ev["passed"] = bool(not after["updates"] and meta_written == 1 and held == 0)
    return ev


# ensure-indexes (ENC-TSK-T85-0O): the ORDINARY (range) indexes the seam's lookups need on FalkorDB. Without them every replayed
# MERGE or MATCH by record_id scans a whole label. Derived, never typed by hand: the union of (a) the lookup keys of the pre-seam
# statements (the golden capture: a node pattern {prop: $param} or a WHERE var.prop = $param on a labelled node) and (b) the keys
# the SOURCE graph indexes or makes unique (the export's schema.json, ordinary_lookup_keys). Vector indexes are ensure-vector-indexes.
# ------------------------------------------------------------------------------------------------
_NODE_RE = re.compile(r"\((\w*)\s*(?::\s*`?(\w+)`?)?\s*(\{[^{}]*\})?\s*\)")
_MAPKEY_RE = re.compile(r"(\w+)\s*:\s*(?:\$\w+|__row\.\w+)")
_WHERE_EQ_RE = re.compile(r"\b(\w+)\.(\w+)\s*=\s*(?:\$\w+|__row\.\w+)")
_CLAUSE_END_RE = re.compile(r"\b(?:SET|RETURN|WITH|MERGE|CREATE|DELETE|DETACH|OPTIONAL|MATCH|ORDER|LIMIT|ON|REMOVE|UNWIND|CALL)\b")


def derived_lookup_keys(shapes: List[Dict[str, Any]]) -> Tuple[Dict[Tuple[str, str], List[str]], List[Dict[str, Any]]]:
    """((label, property) -> callers) for every equality lookup of a LABELLED node in a MATCH or MERGE, and the lookups that name no
    label (a label index cannot serve them: reported, never indexed). SET clauses are not lookups and are cut away."""
    keys: Dict[Tuple[str, str], List[str]] = collections.defaultdict(list)
    unlabelled: List[Dict[str, Any]] = []

    def add(label: str, prop: str, caller: str) -> None:
        if caller not in keys[(label, prop)]:
            keys[(label, prop)].append(caller)

    for sh in shapes:
        text = sh["text"]
        if any(tok in text for tok in NEO4J_ONLY):
            continue
        caller = str(sh["callers"][0])
        var: Dict[str, str] = {}
        for m in _NODE_RE.finditer(text):
            v, label, mp = m.group(1), m.group(2), m.group(3)
            if v and label:
                var[v] = label
            if mp:
                for prop in _MAPKEY_RE.findall(mp):
                    if label:
                        add(label, prop, caller)
                    else:
                        unlabelled.append({"property": prop, "caller": caller, "statement": " ".join(text.split())[:140]})
        # WHERE ... only: from the word WHERE to the next clause keyword
        for wm in re.finditer(r"\bWHERE\b", text):
            tail = text[wm.end():]
            end = _CLAUSE_END_RE.search(tail)
            for v, prop in _WHERE_EQ_RE.findall(tail[: end.start()] if end else tail):
                if v in var:
                    add(var[v], prop, caller)
    return dict(keys), unlabelled


def source_lookup_keys(summary: Dict[str, Any]) -> Dict[Tuple[str, str], str]:
    """(label, property) pairs the source graph covers with a uniqueness constraint or a range index (single-property only: a
    composite key becomes one index per property, which is more than the source has but never less)."""
    out: Dict[Tuple[str, str], str] = {}
    for k in (summary or {}).get("ordinary_lookup_keys", []):
        for label in k["labels"]:
            for prop in k["properties"]:
                out[(label, prop)] = "export schema"
    return out


def _ensure_index_cypher(label: str, prop: str) -> str:
    return f"CREATE INDEX FOR (n:{_ident(label)}) ON (n.{_ident(prop)})"


def _index_rows(fn: "GraphFunction") -> List[Dict[str, Any]]:
    """The engine's own list: CALL db.indexes() -> rows with label, properties, types, status (field names as the engine returns)."""
    return fn.query("CALL db.indexes()")


def _is_operational(row: Dict[str, Any]) -> bool:
    return str(row.get("status", "")).upper() == "OPERATIONAL"  # only the engine's own word counts (run 51570227526: "[Indexing] 0/5114")


def _covers(rows: List[Dict[str, Any]], label: str, prop: str) -> Optional[Dict[str, Any]]:
    for r in rows:
        labels = r.get("label")
        labels = labels if isinstance(labels, list) else [labels]
        props = r.get("properties") or r.get("fields") or []
        props = props if isinstance(props, list) else [props]
        if label not in labels or prop not in props:
            continue
        kind = _prop_types(r, prop)
        if kind is None:  # the engine gave no type for this property: judge as before, by the row as a whole
            whole = json.dumps(r.get("types") or {}).lower()
            if "vector" not in whole and "fulltext" not in whole:
                return r
        elif "range" in kind:  # judge THIS property: a vector or full-text entry on the same label row does not cover a lookup
            return r
    return None


def _timed_lookup(fn: "GraphFunction", label: str, prop: str, value: Any, repeats: int = 5) -> Dict[str, Any]:
    """Wall-clock milliseconds of one lookup by the key, measured from the script (it includes the invoke); the function also logs
    its own [GRAPH-OP] ms for the same calls, readable from its log group. The graph function returns no engine statistics and gets
    none added, so this is the evidence available; a small graph shows little difference."""
    cypher = f"MATCH (n:{_ident(label)} {{{_ident(prop)}: $v}}) RETURN count(n) AS c"
    times: List[float] = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        fn.query(cypher, {"v": value})
        times.append(round((time.perf_counter() - t0) * 1000.0, 1))
    return {"cypher": cypher, "ms_each": times, "ms_min": min(times), "ms_median": sorted(times)[len(times) // 2]}


def vector_option_section(fn: "GraphFunction", set_name: str, options: Dict[str, int], apply: bool, wait_s: float = INDEX_WAIT_S,
                          sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic,
                          spec: Optional[List[Tuple[str, str, int]]] = None) -> Dict[str, Any]:
    """ENC-TSK-T87-1F, the live key's path: the options the ENGINE reports for each vector index against the named set of this key. A dry run reports
    only. With apply, an index whose reported options differ is dropped, created again with the set's options, waited for until OPERATIONAL, and
    read again. An index that does not exist, or whose options the engine does not report, is never touched. The way back is the same command with the
    set changed back to default (LIVE_VECTOR_SET). While an index is rebuilt a vector search on this key answers nothing."""
    spec = spec if spec is not None else derived_index_spec()
    rows = fn.query("CALL db.indexes()")
    items: List[Dict[str, Any]] = []
    todo: List[Tuple[str, str, int]] = []
    for label, prop, dim in spec:
        row = _vector_row(rows, label, prop)
        reported = engine_vector_options(row, prop)
        if row is None:
            item = {"label": label, "reported": None, "action": "no such index: ensure-vector-indexes creates it"}
        elif reported is None:
            item = {"label": label, "reported": None, "action": "the engine reports no options: not touched"}
        else:
            diff = vector_options_differ(reported, options)
            item = {"label": label, "reported": reported, "differs": diff, "action": ("would rebuild" if diff else "as wanted")}
            if diff:
                todo.append((label, prop, dim))
        items.append(item)
    out: Dict[str, Any] = {"set": set_name, "asked": {**VECTOR_DEFAULT_OPTIONS, **options}, "indexes": items, "rebuild_needed": [t[0] for t in todo]}
    if not apply or not todo:
        out["applied"] = False
        return out
    out["applied"] = True
    results: List[Dict[str, Any]] = []
    for label, prop, dim in todo:
        res: Dict[str, Any] = {"label": label}
        drop = drop_vector_index(fn, label, prop)
        res["drop"] = drop
        if drop["gone"]:
            try:
                fn.query(f"CREATE VECTOR INDEX FOR (n:{_ident(label)}) ON (n.{_ident(prop)}) " + vector_options_clause(dim, options))
                res["created"] = True
            except Exception as exc:  # noqa: BLE001
                res["created"] = False
                res["error"] = str(exc)[:300]
        results.append(res)
    wanted = [(t[0], t[1]) for t in todo]

    def not_ready(rs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        bad = []
        for label, prop in wanted:
            r = _vector_row(rs, label, prop)
            if r is None or str(r.get("status", "")).upper() != "OPERATIONAL":
                bad.append({"label": label, "status": _status_text(r)})
        return bad

    after_rows, pending, waited = wait_until_operational(fn, not_ready, wait_s, sleep=sleep, clock=clock)
    out["wait"] = waited
    out["not_operational_after_wait"] = pending
    for res, (label, prop, _d) in zip(results, todo):
        res["reported_after"] = engine_vector_options(_vector_row(after_rows, label, prop), prop)
        res["differs_after"] = vector_options_differ(res["reported_after"], options)
    out["rebuilt"] = results
    out["ok"] = (not pending and all(r.get("created") and not r["differs_after"] for r in results))
    return out


# ENC-TSK-T87-1D: before each gamma Neo4j primary export the backup function creates the lookup indexes and writes their before and after states to the
# backup prefix (ensure-indexes/latest.json); this job holds no right to invoke that function and only reads that document.
NEO4J_INDEX_DOC = "ensure-indexes/latest.json"
NEO4J_INDEX_MAX_AGE_H = 30


def read_neo4j_index_doc(s3: Any, bucket: str, prefix: str, now: Optional[datetime.datetime] = None) -> Dict[str, Any]:
    """The Neo4j side of ensure-indexes, read from S3. An absent, unreadable or foreign document is reported as not available, never as an error:
    the FalkorDB side of the command does not depend on it."""
    key = prefix.rstrip("/") + "/" + NEO4J_INDEX_DOC
    try:
        doc = json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "key": key, "reason": f"{type(exc).__name__}: {str(exc)[:200]}"}
    if doc.get("engine") != "neo4j" or doc.get("env") != "gamma" or doc.get("mode") != "ensure_indexes" or not isinstance(doc.get("targets"), list):
        return {"available": False, "key": key, "reason": "the document is not the gamma Neo4j ensure_indexes result"}
    try:
        when = datetime.datetime.strptime(doc["at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
        age_h = round(((now or datetime.datetime.now(datetime.timezone.utc)) - when).total_seconds() / 3600, 2)
    except Exception:  # noqa: BLE001
        return {"available": False, "key": key, "reason": "the document has no readable time"}
    targets = [{"label": t.get("label"), "property": t.get("property"), "before": t.get("before"), "after": t.get("after"), "created": bool(t.get("created"))} for t in doc["targets"]]
    return {"available": True, "key": key, "at": doc["at"], "age_h": age_h, "stale": age_h > NEO4J_INDEX_MAX_AGE_H, "apply": bool(doc.get("apply")),
            "all_online": bool(doc.get("all_online")), "targets": targets, "created": list(doc.get("created") or [])}


def ensure_indexes(fn: "GraphFunction", shapes: List[Dict[str, Any]], source_summary: Optional[Dict[str, Any]] = None,
                   apply: bool = False, wait_s: float = INDEX_WAIT_S, sleep: Callable[[float], None] = time.sleep,
                   clock: Callable[[], float] = time.monotonic, vector_set: Optional[Tuple[str, Dict[str, int]]] = None,
                   neo4j_doc: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Dry run (default) lists what would be created and what exists. --apply creates what is missing (idempotent: an index that
    exists is not an error), waits until every wanted index is OPERATIONAL, and reads CALL db.indexes() as proof. A MATCH by key is
    timed before and after, when the graph holds data.
    The engine returns one row per label (properties a list, types a map by property) and an ordinary index on a label may set the whole
    row, a vector index included, back to under construction: run this BEFORE ensure_vector_indexes after a load."""
    golden, unlabelled = derived_lookup_keys(shapes)
    wanted: Dict[Tuple[str, str], List[str]] = {k: list(v) for k, v in golden.items()}
    for k, src in source_lookup_keys(source_summary or {}).items():
        wanted.setdefault(k, [])
        if src not in wanted[k]:
            wanted[k].append(src)
    ev: Dict[str, Any] = {"command": "ensure-indexes", "graph": fn.graph, "apply": apply,
                          "wanted": [{"label": k[0], "property": k[1], "from": v} for k, v in sorted(wanted.items())],
                          "lookups_without_a_label": unlabelled,
                          "source_schema_used": bool((source_summary or {}).get("available"))}
    nodes = fn.query("MATCH (n) RETURN count(n) AS c")
    ev["nodes_in_graph"] = int(nodes[0]["c"]) if nodes else -1
    before_rows = _index_rows(fn)
    ev["indexes_before"] = before_rows
    probe_key, probe_value = None, None
    if ev["nodes_in_graph"] > 0:
        for (label, prop) in (("Task", "record_id"),) + tuple(sorted(wanted)):
            vals = fn.query(f"MATCH (n:{_ident(label)}) WHERE n.{_ident(prop)} IS NOT NULL RETURN n.{_ident(prop)} AS v LIMIT 1")
            if vals:
                probe_key, probe_value = (label, prop), vals[0]["v"]
                break
    if probe_key:
        ev["timing_before"] = {"key": list(probe_key), **_timed_lookup(fn, probe_key[0], probe_key[1], probe_value)}
    else:
        ev["timing_before"] = None
    missing = [k for k in sorted(wanted) if _covers(before_rows, k[0], k[1]) is None]
    ev["missing_before"] = [{"label": k[0], "property": k[1]} for k in missing]
    ev["neo4j"] = neo4j_doc if neo4j_doc is not None else {"available": False, "reason": "not read"}
    # the Neo4j lookup indexes: required only once the function's own run applied them (apply true in its document); until then the states are reported
    ev["neo4j_lookup_indexes_online"] = {"required": bool(ev["neo4j"].get("available") and ev["neo4j"].get("apply")),
                                         "ok": bool(ev["neo4j"].get("available") and ev["neo4j"].get("all_online") and not ev["neo4j"].get("stale"))}
    if vector_set is not None:
        try:
            ev["vector"] = vector_option_section(fn, vector_set[0], vector_set[1], False)
        except Exception as exc:  # noqa: BLE001 - the report of a dry run never fails the command
            ev["vector"] = {"error": f"{type(exc).__name__}: {str(exc)[:200]}"}
    if not apply:
        ev["passed"] = None  # a dry run reports
        return ev
    results: List[Dict[str, Any]] = []
    for label, prop in missing:
        row: Dict[str, Any] = {"label": label, "property": prop}
        try:
            fn.query(_ensure_index_cypher(label, prop))
            row["outcome"] = "created"
        except Exception as exc:  # noqa: BLE001
            msg = str(exc)
            head = error_head(exc).lower()
            row["outcome"] = "already_existed" if "already" in head and "index" in head else "error"
            if row["outcome"] == "error":
                row["error"] = msg[:300]
        results.append(row)
    ev["created"] = results
    def not_ready(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        out = []
        for k in sorted(wanted):
            r = _covers(rows, k[0], k[1])
            if r is None or not _is_operational(r):
                out.append({"label": k[0], "property": k[1], "status": _status_text(r)})
        return out

    after_rows, pending, waited = wait_until_operational(fn, not_ready, wait_s, sleep=sleep, clock=clock)
    ev["indexes_after"] = after_rows
    ev["not_operational_after_wait"] = pending
    ev["wait"] = waited
    ev["waited_s"] = waited["waited_s"]
    if probe_key:
        ev["timing_after"] = {"key": list(probe_key), **_timed_lookup(fn, probe_key[0], probe_key[1], probe_value)}
    ev["passed"] = (not pending and all(r["outcome"] in ("created", "already_existed") for r in results) and bool(wanted)
                    and (not ev["neo4j_lookup_indexes_online"]["required"] or ev["neo4j_lookup_indexes_online"]["ok"]))
    if vector_set is not None:      # ENC-TSK-T87-1F: last, because an ordinary index on a label can set its vector row back under construction
        try:
            ev["vector"] = vector_option_section(fn, vector_set[0], vector_set[1], True)
            if ev["vector"].get("applied") and not ev["vector"].get("ok"):
                ev["passed"] = False
        except Exception as exc:  # noqa: BLE001
            ev["vector"] = {"error": f"{type(exc).__name__}: {str(exc)[:200]}"}
            ev["passed"] = False
    return ev


# ------------------------------------------------------------------------------------------------
# empty-graph (ENC-TSK-T85-0N): the way back from a wrong load. The graph function has no drop operation, so the graph is emptied
# with ordinary statements in bounded batches; the key itself stays, empty, which is what the load's emptiness check accepts.
# ------------------------------------------------------------------------------------------------
EMPTY_BATCH = 5000
EMPTY_MAX_BATCHES = 2000  # about ten million nodes at the default batch: a runaway stops here, red
REPO_ROOT_REL = ("..", "..")


class EmptyRefused(Exception):
    """A refusal: nothing was read from or written to the graph."""


SWITCH_TIME_FORMATS = ("%Y%m%dT%H%M%SZ", "%Y-%m-%dT%H:%M:%SZ")


def parse_switch_time(text: str) -> Any:
    """The moment dual-write was switched on, UTC, as YYYYMMDDTHHMMSSZ (the form of an export's run_ts) or YYYY-MM-DDTHH:MM:SSZ."""
    import datetime as _dt

    for fmt in SWITCH_TIME_FORMATS:
        try:
            return _dt.datetime.strptime(str(text), fmt).replace(tzinfo=_dt.timezone.utc)
        except ValueError:
            continue
    raise EmptyRefused(f"switch time {text!r} is not a UTC time (YYYYMMDDTHHMMSSZ or YYYY-MM-DDTHH:MM:SSZ)")


def _repo_file(*parts: str) -> str:
    import os as _os

    here = _os.path.dirname(_os.path.abspath(__file__))
    return _os.path.normpath(_os.path.join(here, *REPO_ROOT_REL, *parts))


REHEARSAL_KEY_RE = re.compile(r"rehearsal-[0-9]{8}")  # fullmatch only: the scratch keys of the ENC-TSK-T86 rehearsals


def empty_graph_guards(graph: str, confirm_graph: str, manifest_path: Optional[str] = None,
                       env_path: Optional[str] = None, today: Optional[str] = None) -> Dict[str, Any]:
    """Every refusal, before any statement. The key is typed twice and equal. Gamma's engine stage is read in BOTH places that
    state it (the manifest's expected_graph_engine.gamma and envs/gamma.yaml graph_engine_stage) and they must agree. Then
    (ENC-TSK-T86-0E):
      the configured graph key (envs/gamma.yaml graph_dual_write_graph)  refused, with one dated exception (ENC-TSK-V40-0B): the
                        env file is gamma's (env_name gamma), the stage is dual-write and graph_empty_configured_key_on names
                        today's UTC date. The line expires by itself at the end of that day.
      stage neo4j       any other key (the graph is only a trial copy)
      stage dual-write  only rehearsal-<8 digits>, and only while the configured key is stated
      stage falkordb, anything else, or the two places differing          refused
    The plane is gamma only (argparse); production is not touched."""
    if not graph or graph != confirm_graph:
        raise EmptyRefused("the graph key must be typed twice and match (--graph and --confirm-graph)")
    if not GRAPH_RE.match(graph):
        raise EmptyRefused("the graph key is not a valid key")
    try:
        with open(manifest_path or _repo_file("infrastructure", "lambda_workflow_manifest.json"), encoding="utf-8") as fh:
            stage = (json.load(fh).get("expected_graph_engine") or {}).get("gamma")
    except Exception as exc:  # noqa: BLE001
        raise EmptyRefused(f"cannot read expected_graph_engine from the manifest: {exc}") from exc
    try:
        with open(env_path or _repo_file("envs", "gamma.yaml"), encoding="utf-8") as fh:
            env_text = fh.read()
    except Exception as exc:  # noqa: BLE001
        raise EmptyRefused(f"cannot read envs/gamma.yaml: {exc}") from exc
    m = re.search(r"^graph_engine_stage:\s*[\"']?([A-Za-z0-9_-]*)[\"']?\s*(?:#.*)?$", env_text, re.M)
    env_stage = m.group(1) if m else None
    if stage not in ("neo4j", "dual-write"):
        raise EmptyRefused(f"the manifest says gamma's graph engine is {stage!r}: this graph may be live")
    if env_stage != stage:
        raise EmptyRefused(f"envs/gamma.yaml graph_engine_stage is {env_stage or 'missing'!r} and the manifest says {stage!r}: "
                           "they must agree")
    k = re.search(r"^graph_dual_write_graph:\s*[\"']?([A-Za-z0-9_-]*)[\"']?\s*(?:#.*)?$", env_text, re.M)
    configured = k.group(1) if k else ""
    if configured and graph == configured:
        name = re.search(r"^env_name:\s*[\"']?([A-Za-z0-9_-]*)[\"']?\s*(?:#.*)?$", env_text, re.M)
        allow = re.search(r"^graph_empty_configured_key_on:\s*[\"']?([0-9]{4}-[0-9]{2}-[0-9]{2})[\"']?\s*(?:#.*)?$", env_text, re.M)
        allowed_on = allow.group(1) if allow else None
        if today is None:
            import datetime as _dt

            today = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d")
        if not (name and name.group(1) == "gamma" and stage == "dual-write" and allowed_on == today):
            raise EmptyRefused(f"{graph!r} is the configured graph key (envs/gamma.yaml graph_dual_write_graph): emptied only on "
                               "gamma at stage dual-write, on the UTC date in graph_empty_configured_key_on "
                               f"(it says {allowed_on or 'nothing'}, today is {today})")
        return {"manifest_stage": stage, "env_stage": env_stage, "configured_key_allowed_on": allowed_on}
    if stage == "dual-write":
        if not configured:
            raise EmptyRefused("stage dual-write, but envs/gamma.yaml states no graph_dual_write_graph: the live key is unknown")
        if not REHEARSAL_KEY_RE.fullmatch(graph):
            raise EmptyRefused("at stage dual-write only a key rehearsal-<8 digits> may be emptied")
    return {"manifest_stage": stage, "env_stage": env_stage}


def repair_guards(graph: str, confirm_graph: str, manifest_path: Optional[str] = None, env_path: Optional[str] = None) -> Dict[str, Any]:
    """For a WRITING repair: the key typed twice; gamma's stage, read in BOTH places that state it, is neo4j or dual-write (the export is
    the truth only while Neo4j is the primary). A stage of falkordb is refused: then the loaded graph is the primary and an old export
    must never overwrite it."""
    if not graph or graph != confirm_graph:
        raise EmptyRefused("the graph key must be typed twice and match (--graph and --confirm-graph)")
    if not GRAPH_RE.match(graph):
        raise EmptyRefused("the graph key is not a valid key")
    try:
        with open(manifest_path or _repo_file("infrastructure", "lambda_workflow_manifest.json"), encoding="utf-8") as fh:
            stage = (json.load(fh).get("expected_graph_engine") or {}).get("gamma")
    except Exception as exc:  # noqa: BLE001
        raise EmptyRefused(f"cannot read expected_graph_engine from the manifest: {exc}") from exc
    try:
        with open(env_path or _repo_file("envs", "gamma.yaml"), encoding="utf-8") as fh:
            m = re.search(r"^graph_engine_stage:\s*[\"']?([A-Za-z0-9_-]*)[\"']?\s*(?:#.*)?$", fh.read(), re.M)
    except Exception as exc:  # noqa: BLE001
        raise EmptyRefused(f"cannot read envs/gamma.yaml: {exc}") from exc
    env_stage = m.group(1) if m else None
    for where, value in (("the manifest's expected_graph_engine.gamma", stage), ("envs/gamma.yaml graph_engine_stage", env_stage)):
        if value not in ("neo4j", "dual-write"):
            raise EmptyRefused(f"{where} is {value!r}: a repair from a Neo4j export runs only while Neo4j is the primary (neo4j or dual-write)")
    return {"manifest_stage": stage, "env_stage": env_stage}


def _counts(fn: GraphFunction) -> Tuple[int, int]:
    n = fn.query("MATCH (n) RETURN count(n) AS c")
    r = fn.query("MATCH ()-[r]->() RETURN count(r) AS c")
    return int(n[0]["c"]) if n else -1, int(r[0]["c"]) if r else -1


TRIAL_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*-(?:t83-0d|probe)-[0-9a-f]{8}$")  # the keys statement-run and probe leave behind
TRIAL_NODES = 250
TRIAL_BATCH = 100


def empty_graph_trial(fn: GraphFunction, run_id: str) -> Dict[str, Any]:
    """Prove the delete path on the engine without touching a real graph: only on a key statement-run or probe left behind and
    only while it is empty, create 250 nodes and 249 relationships, then empty it in batches of 100 (three batches) and read
    0 and 0. Anything else is refused before a statement."""
    if not TRIAL_KEY_RE.match(fn.graph):
        raise EmptyRefused("--trial runs only on a scratch key left by statement-run or probe (name ends -t83-0d-<8 hex> or -probe-<8 hex>)")
    nodes, rels = _counts(fn)
    if nodes != 0 or rels != 0:
        raise EmptyRefused(f"--trial runs only on an EMPTY scratch key; this one holds {nodes} nodes and {rels} relationships")
    fn.query(f"UNWIND range(1, {TRIAL_NODES}) AS i CREATE (:TrialNode {{i: i}})")
    fn.query("MATCH (a:TrialNode), (b:TrialNode) WHERE b.i = a.i + 1 CREATE (a)-[:TRIAL_NEXT]->(b)")
    ev = empty_graph(fn, run_id, apply=True, batch=TRIAL_BATCH)
    ev["trial"] = {"seeded_nodes": TRIAL_NODES, "seeded_relationships": TRIAL_NODES - 1}
    ev["passed"] = bool(ev["passed"]) and ev["before"] == {"nodes": TRIAL_NODES, "relationships": TRIAL_NODES - 1} \
        and ev.get("batches") == 3
    return ev


def empty_graph(fn: GraphFunction, run_id: str, apply: bool = False, batch: int = EMPTY_BATCH,
                max_batches: int = EMPTY_MAX_BATCHES) -> Dict[str, Any]:
    """Count; with ``apply`` delete in bounded batches, then read again. Red unless it ends at 0 nodes and 0 relationships
    (an apply), or reports the counts (a dry run, the default)."""
    ev: Dict[str, Any] = {"command": "empty-graph", "run_id": run_id, "graph": fn.graph, "apply": apply, "batch": batch}
    nodes, rels = _counts(fn)
    ev["before"] = {"nodes": nodes, "relationships": rels}
    if not apply:
        ev["passed"] = None  # a dry run only counts
        return ev
    batches = 0
    deleted = 0
    while nodes > 0 and batches < max_batches:
        fn.query("MATCH (n) WITH n LIMIT $b DETACH DELETE n", {"b": int(batch)})
        batches += 1
        left, _ = _counts(fn)
        deleted += nodes - left if left >= 0 else 0
        if left < 0 or left >= nodes:  # no progress: stop and report, red
            nodes = left
            break
        nodes = left
    # relationships between nodes go with the nodes; a relationship count above 0 with no nodes cannot happen, but it is read
    after_n, after_r = _counts(fn)
    ev.update({"batches": batches, "nodes_deleted": deleted, "after": {"nodes": after_n, "relationships": after_r}})
    ev["passed"] = after_n == 0 and after_r == 0
    return ev


# ------------------------------------------------------------------------------------------------
# delete-junk-nodes (ENC-TSK-V41-0J, ENC-ISS-A55): a related_*_ids value stored as a string was read character by character and
# left one placeholder node per character.
# ------------------------------------------------------------------------------------------------
JUNK_APPROVED = {"Feature": 10, "Issue": 18, "Task": 10}  # the only set a delete may remove
JUNK_MATCH = "(n:Task OR n:Issue OR n:Feature) AND n.is_placeholder = true AND size(n.record_id) = 1"
JUNK_LIST = (f"MATCH (n) WHERE {JUNK_MATCH} RETURN id(n) AS nid, labels(n) AS labels, n.record_id AS record_id, "
             "n.project_id AS project_id")
JUNK_EDGES = f"MATCH (n)-[r]-() WHERE {JUNK_MATCH} RETURN count(DISTINCT id(r)) AS c"
JUNK_DELETE = f"MATCH (n) WHERE id(n) IN $ids AND {JUNK_MATCH} DETACH DELETE n"
DIGEST_RE = re.compile(r"[0-9a-f]{64}")


def junk_listing(fn: GraphFunction) -> Dict[str, Any]:
    """The selected nodes, their count per label, the relationships attached to them and the digest of the set."""
    nodes = sorted(({"label": str((r["labels"] or [""])[0]), "record_id": r["record_id"], "project_id": r["project_id"],
                     "nid": r["nid"]} for r in fn.query(JUNK_LIST)),
                   key=lambda n: (n["label"], str(n["record_id"]), str(n["project_id"]), n["nid"]))
    edges = fn.query(JUNK_EDGES)
    text = json.dumps([[n["label"], n["record_id"], n["project_id"], n["nid"]] for n in nodes])
    return {"nodes": nodes, "count": len(nodes), "by_label": dict(collections.Counter(n["label"] for n in nodes)),
            "relationships": int(edges[0]["c"]) if edges else 0, "digest": hashlib.sha256(text.encode()).hexdigest()}


def delete_junk_nodes(fn: GraphFunction, run_id: str, apply: bool = False, digest: str = "") -> Dict[str, Any]:
    """List; with ``apply`` delete exactly the listed set, only when its digest and its count per label are the expected ones."""
    ev: Dict[str, Any] = {"command": "delete-junk-nodes", "run_id": run_id, "graph": fn.graph, "apply": apply}
    before_n, before_r = _counts(fn)
    listing = junk_listing(fn)
    ev["graph_before"] = {"nodes": before_n, "relationships": before_r}
    ev["selected"] = listing
    ev["is_approved_set_size"] = listing["by_label"] == JUNK_APPROVED
    if not apply:
        ev["passed"] = None  # a dry run only lists
        return ev
    refused = []
    if listing["digest"] != digest:
        refused.append("the digest of the selected set is not the one given")
    if listing["by_label"] != JUNK_APPROVED:
        refused.append(f"the selected count per label is {listing['by_label']}, not {JUNK_APPROVED}")
    if refused:
        ev.update({"refused": refused, "passed": False})
        return ev
    fn.query(JUNK_DELETE, {"ids": [n["nid"] for n in listing["nodes"]]})
    after_n, after_r = _counts(fn)
    left = junk_listing(fn)["count"]
    ev.update({"graph_after": {"nodes": after_n, "relationships": after_r}, "selected_after": left,
               "nodes_deleted": before_n - after_n, "relationships_deleted": before_r - after_r})
    ev["passed"] = left == 0
    return ev


# ------------------------------------------------------------------------------------------------
# read-compare (ENC-TSK-T87-0H): the reader statements on both engines, compared by digest. The Neo4j side is the gamma backup function in
# its read_compare mode, started by the second target of its existing gamma schedule (it holds the driver; no Neo4j credential reaches the
# runner, and this job holds no right to invoke it): it writes the digest document and read-compare/latest.json to the plane's backup prefix,
# and this script reads them. The one canonical form is read_compare_canon.py, which that function ships and this script loads from the same file.
# ------------------------------------------------------------------------------------------------
ONE_REPLY_LIMIT = 5_500_000


class ReplyTooLarge(RuntimeError):
    """The function answered {"error": "reply_too_large"}: the run fails, a result is never cut."""


def _canon_module() -> Any:
    import importlib.util
    import os as _os

    if "read_compare_canon" in sys.modules:
        return sys.modules["read_compare_canon"]
    here = _os.path.dirname(_os.path.abspath(__file__))
    path = _os.path.normpath(_os.path.join(here, "..", "..", "backend", "lambda", "neo4j_backup", "read_compare_canon.py"))
    spec = importlib.util.spec_from_file_location("read_compare_canon", path)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    sys.modules["read_compare_canon"] = mod
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def read_statements() -> Dict[str, Dict[str, Any]]:
    """The shipped list of read statements by id (the same file the backup function runs from)."""
    import os as _os

    here = _os.path.dirname(_os.path.abspath(__file__))
    path = _os.path.normpath(_os.path.join(here, "..", "..", "backend", "lambda", "neo4j_backup", "read_statements.json"))
    with open(path) as fh:
        return {s["id"]: s for s in json.load(fh)["statements"]}


# The FalkorDB forms of the DIALECT statements as DOC-6605B603BA99 writes them (R03/R16 paths, R26 pathway edges). R02 and the export pages are
# imported from the code that uses them (falkordb_forms.py, the exporter). These two sit in the seam lane's reader branch, which is not on this
# tree: when it lands, import them from there and delete these copies (the evidence names where each form came from).
PATH_FORM = ("MATCH (a), (b) WHERE a.record_id = $from_id AND a.project_id = $project_id AND b.record_id = $to_id AND b.project_id = $project_id "
             "WITH a, b, shortestPath((a)-[{types}*..{depth}]-(b)) AS path WHERE path IS NOT NULL RETURN path")
PATHWAY_FORM = ("MATCH (anchor {{record_id: $rid, project_id: $pid}}) MATCH (target) WHERE target.record_id IN $rids AND target.project_id = $pid "
                "AND target.record_id <> $rid WITH anchor, target, shortestPath((anchor)-[:{union}*1..3]-(target)) AS path UNWIND relationships(path) AS rel "
                "WITH DISTINCT type(rel) AS etype, startNode(rel).record_id AS s, endNode(rel).record_id AS e RETURN etype, s, e")
PROJECT_TYPES_QUERY = "MATCH (:Project)-[r]-() RETURN DISTINCT type(r) AS t"
ALL_TYPES_QUERY = "CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType AS t"


# ENC-TSK-T87-1E (read-compare fixes from the run of 2026-12-26):
# R02: one reply with up to 10,000 WHOLE nodes per anchor (embeddings included) used up the graph function's memory and its 30 s. The reader itself asks for
# 100 (MAX_RESULTS) and reads nodes in chunks by id, so the test now does the same in two steps: per anchor only the distinct engine ids of the neighbours
# (same pattern, depth 2, start scoped by project), then the nodes by id in chunks, each node read ONCE for all anchors, only the properties that make the
# stable key. The rows (neighbor, start) handed to the canon rule are rebuilt from those, so the digest is the one the whole-node form would give.
NEIGHBOR_WALK = ("MATCH p = (start)-[*1..2]-(neighbor) WHERE start.record_id = $record_id AND start.project_id = $project_id "
                 "WITH neighbor, min(length(p)) AS dist ORDER BY dist ASC RETURN id(neighbor) AS nid LIMIT $limit")
NEIGHBOR_NODE_KEYS = ("MATCH (n) WHERE id(n) IN $ids RETURN id(n) AS nid, labels(n) AS labels, n.record_id AS record_id, n.doc_id AS doc_id, "
                      "n.id AS id, n.item_id AS item_id, n.project_id AS project_id")
NEIGHBOR_CHUNK = 500
# R05: FalkorDB does not multiply parallel edges when the relationship is not named in the pattern (a limitation its documentation lists), Neo4j does.
# The FalkorDB form names the relationship and counts it. Source: FalkorDB documentation (known limitations) as read by the lead, ENC-TSK-T87-1E.
R05_FALKORDB_FORM = ("MATCH (n)-[r]-(m) WHERE n.project_id = $project_id AND m.project_id = $project_id AND coalesce(n.is_placeholder, false) = false "
                     "AND coalesce(m.is_placeholder, false) = false AND n.record_id IS NOT NULL RETURN n.record_id AS seed, count(r) AS d ORDER BY d DESC, seed LIMIT 1")


def whole_floats_to_ints(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """R58 (rule count): FalkorDB returns sum() as a float (12.0) where Neo4j returns an integer (12), and the canon hashes the two differently. On the
    ops side only: a whole-number float becomes an int. A fraction stays; read_compare_canon.py is lambda code and is not touched."""
    out = []
    for r in rows:
        out.append({k: (int(v) if isinstance(v, float) and v == v and v not in (float("inf"), float("-inf")) and v == int(v) else v) for k, v in r.items()})
    return out


def _neighbors_two_step(execute: Callable[[str, Dict[str, Any]], Tuple[List[str], List[Dict[str, Any]]]], canon: Any, stmt: Dict[str, Any],
                        row_cap: Optional[int]) -> Dict[str, Any]:
    """R02 on FalkorDB in two bounded steps (see NEIGHBOR_WALK). A walk at the cap, like a run at the row cap, marks the run capped and the caller fails."""
    runs_params = canon.bind_runs(stmt)
    walked: List[Tuple[str, Dict[str, Any], List[int]]] = []
    needed: List[int] = []
    capped: List[str] = []
    for label, params in runs_params:
        _, rows = execute(NEIGHBOR_WALK, params)
        ids = [int(r["nid"]) for r in rows]
        if (row_cap and len(ids) >= row_cap) or (params.get("limit") == canon.LIMIT_ALL and len(ids) >= canon.LIMIT_ALL):
            capped.append(label)
        walked.append((label, params, ids))
        needed.extend(ids)
    nodes: Dict[int, Dict[str, Any]] = {}
    todo = sorted(set(needed))
    for at in range(0, len(todo), NEIGHBOR_CHUNK):
        chunk = todo[at:at + NEIGHBOR_CHUNK]
        _, rows = execute(NEIGHBOR_NODE_KEYS, {"ids": chunk})
        if (row_cap and len(rows) >= row_cap):
            capped.append("nodes chunk")
        for r in rows:
            props = {k: r[k] for k in ("record_id", "doc_id", "id", "item_id", "project_id") if r.get(k) is not None}
            nodes[int(r["nid"])] = {"$graph": "node", "id": int(r["nid"]), "labels": list(r.get("labels") or []), "properties": props}
        missing = [i for i in chunk if i not in nodes]
        if missing:
            raise RuntimeError(f"R02: {len(missing)} neighbour id(s) read by the walk are gone when read by id (the graph changed under the run)")
    runs = []
    canonical = 0
    for label, params, ids in walked:
        start = {"$graph": "node", "id": -1, "labels": [], "properties": {"record_id": params["record_id"]}}
        rows = [{"neighbor": nodes[i], "start": start} for i in ids]
        canonical += canonical_bytes_of(canon, "neighbors", ["neighbor", "start", "path_lists"], rows)
        run = canon.digest_run("neighbors", ["neighbor", "start", "path_lists"], rows)
        run["label"] = label
        runs.append(run)
    doc = {"id": stmt["id"], "rule": canon.rule_of(stmt), "runs": runs, "n": sum(r["n"] for r in runs), "d": canon._h([r["d"] for r in runs]),
           "text_sha256": canon.statement_text_sha256(NEIGHBOR_WALK + "\n" + NEIGHBOR_NODE_KEYS), "canonical_bytes": canonical}
    if capped:
        doc["capped"] = capped
    return doc


class FalkorForms:
    """The text the FalkorDB side runs for a listed statement: its own form for the DIALECT ids and R12, else the listed text unchanged."""

    def __init__(self, execute: Callable[[str, Dict[str, Any]], Tuple[List[str], List[Dict[str, Any]]]], canon: Any):
        self.execute, self.canon = execute, canon
        self._types: Optional[List[str]] = None
        self.source: Dict[str, str] = {}

    def path_types(self) -> List[str]:
        """Every relationship type of the graph except those that touch a Project node (read once per run), as _path_edge_allowlist does."""
        if self._types is None:
            _, allrows = self.execute(ALL_TYPES_QUERY, {})
            _, projrows = self.execute(PROJECT_TYPES_QUERY, {})
            skip = {r["t"] for r in projrows}
            self._types = sorted(r["t"] for r in allrows if r["t"] not in skip)
        return self._types

    def text(self, stmt: Dict[str, Any]) -> str:
        i, listed = stmt["id"], stmt["statement"]
        if stmt.get("falkordb_form"):  # the list carries this form itself (R12)
            self.source[i] = "read-statements list falkordb_form"
            return stmt["falkordb_form"]
        if i == "R02":
            self.source[i] = "graph-plane two-step walk (ids per anchor, then nodes by id in chunks): ENC-TSK-T87-1E"
            return NEIGHBOR_WALK
        if i == "R05":
            self.source[i] = "graph-plane constant R05_FALKORDB_FORM (named relationship, count(r)): FalkorDB documentation limitation, ENC-TSK-T87-1E"
            return R05_FALKORDB_FORM
        if i in ("R03", "R16"):
            self.source[i] = "DOC-6605B603BA99 (reader branch of the seam lane)"
            depth = re.search(r"\*\.\.(\d+)\]", listed).group(1)
            types = self.path_types()
            return PATH_FORM.replace("[{types}*", ("[:" + "|".join(types) + "*") if types else "[*").format(depth=depth)
        if i == "R26":
            self.source[i] = "DOC-6605B603BA99 (reader branch of the seam lane)"
            return PATHWAY_FORM.format(union=re.search(r"\[:([A-Za-z_|]+)\*1\.\.3\]", listed).group(1))
        if i == "R51":
            self.source[i] = "neo4j_backup NODE_PAGE_CYPHER_FALKORDB"
            return _backup_module().NODE_PAGE_CYPHER_FALKORDB
        if i == "R52":
            self.source[i] = "neo4j_backup REL_PAGE_CYPHER_FALKORDB"
            return _backup_module().REL_PAGE_CYPHER_FALKORDB
        return listed


def canonical_bytes_of(canon: Any, rule: str, columns: List[str], rows: List[Dict[str, Any]]) -> int:
    """The length in bytes of the canonical text of one answer: what read_compare_canon.digest_run hashes, row by row, as compact JSON (the cells of a row; for
    a nodeset each DISTINCT node; for the special rules the cells of _special_row). Two answers with the same digest have the same canonical text, so this is
    one number for both engines. It is NOT the size of a reply."""
    dump = canon._dump
    if rule in canon.SPECIAL_RULES:
        return sum(len(dump(canon._special_row(rule, r)[1]).encode()) for r in rows)
    if rule == "flow" and list(columns) == ["total"]:
        return len(dump(["flow-total", int(rows[0]["total"]) if rows else 0]).encode())
    total = 0
    seen: set = set()
    for row in rows:
        cells = [canon.canon(row[c]) for c in columns]
        if rule in ("edges", "flow"):
            cells = [c for c, name in zip(cells, columns) if name not in canon.INFORMATIVE_COLUMNS]
        if rule == "nodeset":
            nodes = [c for c in cells if isinstance(c, list) and c and c[0] == "N"]
            nodes += [n for c in cells if isinstance(c, list) and c and c[0] == "P" for n in c[1]]
            for n in nodes:
                text = dump(n)
                if text not in seen:
                    seen.add(text)
                    total += len(text.encode())
            continue
        total += len(dump(cells).encode())
    return total


def _falkordb_execute(fn: GraphFunction, stats: Dict[str, int]) -> Callable[[str, Dict[str, Any]], Tuple[List[str], List[Dict[str, Any]]]]:
    def execute(text: str, params: Dict[str, Any]) -> Tuple[List[str], List[Dict[str, Any]]]:
        body = fn._invoke({"op": "query", "graph": fn.graph, "cypher": text, "params": params, "read_only": True})
        if not isinstance(body, dict) or "rows" not in body:
            if isinstance(body, dict) and body.get("error") == "reply_too_large":
                raise ReplyTooLarge(f"reply_too_large: {body.get('bytes')} bytes")
            raise RuntimeError("unexpected reply of op query: %s" % str(body)[:200])
        stats["bytes"] += len(json.dumps(body))
        cols = [h[1] if isinstance(h, (list, tuple)) and len(h) > 1 else h for h in body["header"]]
        return cols, [dict(zip(cols, row)) for row in body["rows"]]

    return execute


def _falkordb_side(fn: GraphFunction, canon: Any, listed: Dict[str, Dict[str, Any]], ids: List[str], row_cap: Optional[int],
                   forms: Optional[Any] = None) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    stats = {"bytes": 0}
    execute = _falkordb_execute(fn, stats)
    forms = forms or FalkorForms(execute, canon)
    titles: Dict[str, Any] = {}
    if any(set(listed[i]["params"]) & {"search_query", "tokens"} for i in ids):
        for anchor in canon.ANCHORS:
            _, rows = execute(listed[canon.TITLE_STATEMENT]["statement"], {"project_id": canon.PROJECT_ID, "rid": anchor})
            if rows:
                titles[anchor] = rows[0].get("title")
    for i in ids:
        t0 = time.perf_counter()
        before = stats["bytes"]
        try:
            extra = listed[i].get("falkordb_params_added") or {}
            seen_answers: List[Tuple[List[str], List[Dict[str, Any]]]] = []

            def _record(cr: Tuple[List[str], List[Dict[str, Any]]], _acc: Any = seen_answers) -> Tuple[List[str], List[Dict[str, Any]]]:
                _acc.append(cr)
                return cr

            run_execute = (lambda text, params, _x=extra: _record(execute(text, dict(params, **_x))))
            if canon.rule_of(listed[i]) == "count":     # R58: sum() comes back as a float on FalkorDB (see whole_floats_to_ints)
                run_execute = (lambda text, params, _x=extra: _record((lambda cr: (cr[0], whole_floats_to_ints(cr[1])))(execute(text, dict(params, **_x)))))
            if i == "R02":
                forms.text(listed[i])                    # records where the form came from
                doc = _neighbors_two_step(execute, canon, listed[i], row_cap)
            else:
                doc = canon.run_statement(listed[i], run_execute, titles, row_cap, text=forms.text(listed[i]),
                                          paging=canon.paging_for("falkordb", canon.rule_of(listed[i])))
        except ReplyTooLarge as exc:
            doc = {"id": i, "rule": canon.rule_of(listed[i]), "runs": [], "n": 0, "d": "", "error": str(exc), "too_large": True}
        except Exception as exc:  # noqa: BLE001 - an engine refusal of a RUN statement is a result, not a crash
            doc = {"id": i, "rule": canon.rule_of(listed[i]), "runs": [], "n": 0, "d": "", "error": str(exc)[:300]}
        doc["ms"] = int((time.perf_counter() - t0) * 1000)
        if "canonical_bytes" not in doc and not doc.get("error"):
            try:
                doc["canonical_bytes"] = sum(canonical_bytes_of(canon, canon.rule_of(listed[i]), cols, rows) for cols, rows in seen_answers)
            except Exception:  # noqa: BLE001 - a size is informative; it never fails a statement
                doc["canonical_bytes"] = None
        doc["bytes"] = stats["bytes"] - before
        if i in forms.source:
            doc["form_from"] = forms.source[i]
        out[i] = doc
    return out


DIGEST_MAX_AGE_H = 30  # the Neo4j side runs once a day; an older digest is not today's comparison
READ_COMPARE_LATEST = "read-compare/latest.json"


def _neo4j_digest(s3: Any, bucket: str, prefix: str, now: Optional[datetime.datetime] = None) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """The Neo4j side of the comparison, read from S3 (ENC-TSK-T87-0H): the scheduled gamma backup function (mode read_compare) wrote the digest
    document and read-compare/latest.json that names it. This job holds no right to invoke that function; it only reads what it wrote. The
    document is checked against the sha256 and byte count latest.json recorded, and must be from the last DIGEST_MAX_AGE_H hours."""
    latest = json.loads(s3.get_object(Bucket=bucket, Key=prefix + READ_COMPARE_LATEST)["Body"].read())
    for k in ("run_id", "event_time", "key", "sha256", "bytes"):
        if k not in latest:
            raise RuntimeError(f"{READ_COMPARE_LATEST} has no {k}")
    when = datetime.datetime.strptime(latest["event_time"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    age_h = ((now or datetime.datetime.now(datetime.timezone.utc)) - when).total_seconds() / 3600
    if age_h > DIGEST_MAX_AGE_H:
        raise RuntimeError(f"the Neo4j digest is from {latest['event_time']} ({age_h:.1f} h old, more than {DIGEST_MAX_AGE_H} h): the scheduled run did not write today's")
    body = s3.get_object(Bucket=bucket, Key=latest["key"])["Body"].read()
    if hashlib.sha256(body).hexdigest() != latest["sha256"] or len(body) != latest["bytes"]:
        raise RuntimeError("the digest document does not match the sha256 and size read-compare/latest.json recorded")
    doc = json.loads(body)
    if doc.get("engine") != "neo4j" or doc.get("env") != "gamma" or doc.get("run_id") != latest["run_id"]:
        raise RuntimeError("the digest document is not the gamma Neo4j read comparison latest.json names")
    return dict(latest, age_h=round(age_h, 2)), doc["statements"]


def _neo4j_canonical(neo_doc: Dict[str, Any], fal_doc: Dict[str, Any]) -> Dict[str, Any]:
    """The canonical text size of Neo4j's answer. The Neo4j digest file stores hashes (a stable key, a row hash and field hashes per row), not rows, and no size.
    Where the two digests are equal the canonical text of both answers is the same, so its length is a fact for both engines. Where they differ the size is not
    computed from the digest file (it holds no rows) and is left null: never a guess."""
    same = bool(neo_doc.get("d")) and neo_doc.get("d") == fal_doc.get("d") and fal_doc.get("canonical_bytes") is not None
    if same:
        return {"canonical_bytes": fal_doc["canonical_bytes"], "canonical_bytes_note": "equal digest, same canonical text"}
    return {"canonical_bytes": None, "canonical_bytes_note": "the digests differ and the Neo4j digest file stores hashes, not rows: its canonical size is not known"}


def read_compare(fn: GraphFunction, s3: Any, bucket: str, prefix: str, run_id: str, now: Optional[datetime.datetime] = None) -> Dict[str, Any]:
    canon = _canon_module()
    listed = read_statements()
    run_ids = sorted(i for i, s in listed.items() if s["class"] in ("RUN", "DIALECT", "HELPER"))  # DIALECT and HELPER: Neo4j text on Neo4j, the FalkorDB form on FalkorDB
    latest, neo = _neo4j_digest(s3, bucket, prefix.rstrip("/") + "/", now)
    missing = [i for i in run_ids if i not in neo]
    if missing:
        raise RuntimeError(f"the Neo4j digest has no statement {', '.join(missing)} (the shipped list and the digest disagree)")
    # ENC-TSK-T87-0L: the digest carries a sha256 of the text each statement was run with. A statement whose hash is missing (a digest of the old
    # shape) or differs from this checkout's list was run with another text: the run fails and names the ids, it never says equal or differs.
    stale = [i for i in run_ids if neo[i].get("text_sha256") != canon.statement_text_sha256(listed[i]["statement"])]
    if stale:
        raise RuntimeError(f"the Neo4j digest was made with another text (hash missing or different) for statement(s) {', '.join(stale)}: "
                           "the run is refused; use a digest written by the current list")
    health = fn._invoke({"op": "health"})
    cap = (health.get("config") or {}).get("RESULTSET_SIZE")
    row_cap = cap if isinstance(cap, int) and cap > 0 else None
    evidence: Dict[str, Any] = {"command": "read-compare", "run_id": run_id, "graph": fn.graph, "engine_module_version": health.get("module_version"),
                                "row_cap": row_cap, "statements": [], "refused_by_design": [], "dialect": [], "no_row_contents": True,
                                "neo4j": {k: latest[k] for k in ("run_id", "event_time", "key", "bytes", "sha256", "age_h")},
                                "note": "Neo4j was read when the schedule fired (event_time); FalkorDB is read now. A record written in between can show as a difference."}
    fal = _falkordb_side(fn, canon, listed, run_ids, row_cap)

    def verdict(i: str, neo_doc: Dict[str, Any], fal_doc: Dict[str, Any]) -> Dict[str, Any]:
        rule = canon.rule_of(listed[i])
        if fal_doc.get("too_large") or fal_doc.get("capped") or neo_doc.get("capped"):
            return {"result": "fails_cap_or_size", "n_neo4j": neo_doc["n"], "n_falkordb": fal_doc["n"], "differing": []}
        if fal_doc.get("error"):
            return {"result": "falkordb_refused_a_run_statement", "n_neo4j": neo_doc["n"], "n_falkordb": 0, "differing": [], "error": fal_doc["error"][:200]}
        out = canon.compare_statement(rule, neo_doc, fal_doc)
        if out["result"] == "differs" and i in canon.INFORMATIVE_IDS:
            out = dict(out, result="informative_difference",
                       note="each engine picks its own shortest path; the helper statement %s decides" % next(h for h, s in listed.items() if s.get("helper_for") == i))
        if out["result"] not in ("equal", "expected_difference", "informative_difference") and i in canon.FLOW_WEIGHT_NOTE_IDS:
            out = dict(out, note="possible cause: the score uses flow_weight, which gamma's FalkorDB copy does not follow until ENC-TSK-T85-0K is on "
                                 "and a strict reload is done; not hidden, still a difference")
        return out

    first_pass = {i: verdict(i, neo[i], fal[i]) for i in run_ids}
    differing = [i for i in run_ids if first_pass[i]["result"] not in ("equal", "expected_difference", "informative_difference")]
    # FalkorDB keeps moving while this runs: a statement that differs is read a second time on FalkorDB, and only what differs twice is reported.
    # The Neo4j side is one stored read and cannot be repeated from here.
    second_pass: Dict[str, Any] = {}
    persistent: List[str] = []
    if differing:
        fal2 = _falkordb_side(fn, canon, listed, differing, row_cap)
        for i in differing:
            second_pass[i] = verdict(i, neo[i], fal2[i])
            if second_pass[i]["result"] not in ("equal", "expected_difference", "informative_difference"):
                persistent.append(i)
    for i in run_ids:
        res = dict(first_pass[i])
        if i in second_pass and i not in persistent:
            res = dict(second_pass[i], read_twice="differed once, equal on the second FalkorDB read (writes in flight)")
        elif i in persistent:
            res = dict(second_pass[i], read_twice="differs on both FalkorDB reads")
        evidence["statements"].append({"id": i, "class": listed[i]["class"], "rule": canon.rule_of(listed[i]), "callers": listed[i]["callers"],
                                       **({"falkordb_form_from": fal[i]["form_from"]} if fal[i].get("form_from") else {}),
                                       # ENC-TSK-T87-0H criterion 1: per statement and engine the time, row count, reply size and digest. The Neo4j digest
                                       # file holds no reply size (the backup function writes rows, ms, digest and text hash only): reply_bytes is null there.
                                       "neo4j": dict({"rows": neo[i]["n"], "ms": neo[i].get("ms"), "reply_bytes": neo[i].get("bytes"), "digest": neo[i].get("d")}, **_neo4j_canonical(neo[i], fal[i])),
                                       "falkordb": {"rows": fal[i]["n"], "ms": fal[i].get("ms"), "reply_bytes": fal[i].get("bytes"), "digest": fal[i].get("d"),
                                                    "canonical_bytes": fal[i].get("canonical_bytes")},
                                       "runs": len(fal[i]["runs"]), **res})
    for i, s in sorted(listed.items()):
        if s["class"] == "REFUSED":
            evidence["refused_by_design"].append({"id": i, "result": "refused_as_expected", "sent_to_engine": False})
    for i, s in sorted(listed.items()):
        if s["class"] == "DIALECT":
            evidence["dialect"].append(_dialect_rejection(fn, i, s, canon))
    bad = canon.decide(evidence["statements"])
    unexpected = [d["id"] for d in evidence["dialect"] if d["result"] != "rejected_as_expected"]
    evidence["neo4j_reply_size_in_digest"] = any("bytes" in neo[i] for i in run_ids)
    if not evidence["neo4j_reply_size_in_digest"]:
        evidence["neo4j_reply_size_note"] = "the Neo4j digest file holds no reply size per statement; its reply_bytes is null (the backup function is not changed for it)"
    evidence.update({"differing_statements": bad["differing_statements"],
                     "dialect_forms_compared": True, "dialect_unexpected": unexpected,
                     "passed": bool(bad["passed"] and not unexpected)})
    return evidence


# ------------------------------------------------------------------------------------------------
# ENC-TSK-T87-2B: the reads the readers really send (reader_texts.py), on gamma's FalkorDB only; informative, read only, own 240 s budget
# ------------------------------------------------------------------------------------------------
def _reader_texts_module() -> Any:
    import importlib.util

    if "reader_texts" in sys.modules:
        return sys.modules["reader_texts"]
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reader_texts.py")
    spec = importlib.util.spec_from_file_location("reader_texts", path)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    sys.modules["reader_texts"] = mod
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def reader_texts_evidence(fn: Any, s3: Any, bucket: str, prefix: str, export_run_ts: str, project_id: str = "enceladus",
                          clock: Callable[[], float] = time.monotonic) -> Dict[str, Any]:
    """Part 1 always (FalkorDB against FalkorDB on the key); part 2 only when the key names the export it was loaded from (run_ts_from_key, or --run-ts): the
    expected rows come from that export. Nothing is written; record ids and counts only."""
    rt = _reader_texts_module()
    t0 = clock()
    canon, listed = _canon_module(), read_statements()
    stats = {"bytes": 0}
    execute = _falkordb_execute(fn, stats)
    forms = FalkorForms(execute, canon)
    wf = _falkordb_forms()
    degrees = {str(r["rid"]): int(r["deg"]) for r in fn.query(walk_degree_statement(wf), {"pid": project_id}) if r.get("rid")}
    best = [a["rid"] for a in walk_check_anchors(degrees, best=rt.BEST_CONNECTED, sample=0)]
    anchors = best + [a for a in canon.ANCHORS[:6] if a not in best]
    graph = None
    if export_run_ts:
        _block, nodes_raw, rels_raw = read_export(s3, bucket, prefix.rstrip("/") + "/", "gamma", export_run_ts)
        graph = export_evaluator_graph(nodes_raw, rels_raw)
        del nodes_raw, rels_raw

    def memory_ok() -> Tuple[bool, str]:
        try:
            mem = fn.memory()
            free = (1.0 - (mem["used_memory_rss"] / mem["total_system_memory"]) if mem.get("total_system_memory") and mem.get("used_memory_rss") else None)
        except Exception as exc:  # noqa: BLE001 - without the number no read is started
            return False, f"engine memory not read: {type(exc).__name__}"
        if free is None:
            return False, "engine memory not measured"
        return (free >= LARGEST_MIN_FREE_SHARE), f"free engine memory {round(free, 4)} below {LARGEST_MIN_FREE_SHARE}"

    ctx = rt.Ctx(fn, rt.load_readers(), listed, canon, execute, forms.text, anchors, clock() + rt.BLOCK_BUDGET_S, graph, clock, memory_ok,
                 extras={"NEIGHBOR_WALK": NEIGHBOR_WALK, "NEIGHBOR_NODE_KEYS": NEIGHBOR_NODE_KEYS})
    # more anchors, tried only while fewer than 3 cases of a read had rows (a read that is empty on the first anchors proves nothing): the next best connected
    ctx.fill_anchors = [a["rid"] for a in walk_check_anchors(degrees, best=16, sample=0) if a["rid"] not in anchors]
    out = rt.run_block(ctx, t0)
    out["export_run_ts"] = export_run_ts or None
    out["function_reply_bytes_listed_texts"] = stats["bytes"]
    return out


def read_compare_public_view(evidence: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    """The read-compare evidence as the public job log gets it (ENC-TSK-T87-2C): the reader_texts block without its id lists and error texts; statements[].differing
    (the keys of the rows that differ: a listed text such as R02 has no project filter on the neighbour) as {entries, ids: withheld}; differing_statements when it
    carries anything but statement ids; the per-anchor error text of walk_fixed_vs_present as the exception type. Everything else as it was."""
    public = dict(evidence)
    withheld: List[str] = []
    block = evidence.get("reader_texts")
    if isinstance(block, dict):
        public_block, w = _reader_texts_module().public_reader_texts(block)
        public["reader_texts"] = public_block
        withheld.extend(w)
    if isinstance(evidence.get("statements"), list):
        stmts = []
        for st in evidence["statements"]:
            if isinstance(st, dict) and isinstance(st.get("differing"), list):
                st = dict(st, differing={"entries": len(st["differing"]), "ids": "withheld"})
                withheld.append(f"{st.get('id')}.differing")
            stmts.append(st)
        public["statements"] = stmts
    ds = evidence.get("differing_statements")
    if isinstance(ds, list) and not all(isinstance(x, str) and re.fullmatch(r"R\d+", x) for x in ds):
        public["differing_statements"] = {"entries": len(ds), "ids": "withheld"}
        withheld.append("differing_statements")
    walk = evidence.get("walk_fixed_vs_present")
    if isinstance(walk, dict) and isinstance(walk.get("anchors"), list):
        anchors = []
        for row in walk["anchors"]:
            if isinstance(row, dict) and isinstance(row.get("error"), str):
                row = dict(row, error=row["error"].split(":", 1)[0][:80])
            anchors.append(row)
        public["walk_fixed_vs_present"] = dict(walk, anchors=anchors)
    return public, withheld


def emit_read_compare(command: str, run_id: str, evidence: Dict[str, Any], log_group: Optional[str], stream: Optional[str], sink: str, fn: Optional["GraphFunction"],
                      out: Any = None, err: Any = None) -> None:
    """stdout (the public job log) gets the public view; the function sink gets the full evidence with out=io.StringIO() (the same pattern as the parity branch). With
    another sink the withheld lists are written nowhere and one line says so."""
    public, withheld = read_compare_public_view(evidence)
    if sink == "function":
        emit(command, run_id, public, None, out=out, stream=stream, sink="stdout", fn=fn)
        emit(command, run_id, evidence, None, out=io.StringIO(), stream=stream, sink="function", fn=fn)
        return
    emit(command, run_id, public, log_group, out=out, stream=stream, sink=sink, fn=fn)
    if withheld:
        print("the withheld id lists were not written: use --evidence-sink function for them", file=err or sys.stderr)


# The exact refusals FalkorDB 6.0.3 gave the Neo4j text of the seven DIALECT statements (read on a scratch engine, ENC-TSK-T87-0H); nothing wider.
ENGINE_REFUSAL_MARKERS = ("Type mismatch: expected List, String, or Null but was Path",                      # R02
                          "FalkorDB currently only supports shortestPaths in WITH or RETURN clauses",         # R03 R16 R26
                          "Unknown function 'elementId'",                                                      # R51 R52
                          "Type mismatch: expected List, String, or Null but was VecF32")                      # R12
NOT_A_REFUSAL_MARKERS = ("timed out", "timeout", "Timeout", "Max pending", "LOADING", "Connection", "connect", "throttl", "Throttl", "Rate exceeded",
                         "Task timed out", "ECONN", "Broken pipe")


def is_engine_refusal(text: str, error_type: Optional[str] = None) -> bool:
    """True only for the engine refusing the TEXT of a statement (syntax, an unknown function or procedure, a type): the function's error is the engine's
    ResponseError (``error_type``, from the Lambda error payload; without it the word ResponseError must be in the message) and its message, BEFORE
    ', errCtx:', is one of the known refusals. The errCtx repeats the statement and its parameters, so neither a refusal marker nor a not-a-refusal marker
    (connect, timeout ...) is read inside it. A timeout, a throttle or an engine that is down is not a refusal."""
    head = text.split(", errCtx:", 1)[0]
    typed = (error_type == "ResponseError") if error_type else ("ResponseError" in head)
    return bool(typed and any(m in head for m in ENGINE_REFUSAL_MARKERS) and not any(m in head for m in NOT_A_REFUSAL_MARKERS))


def _dialect_rejection(fn: GraphFunction, i: str, s: Dict[str, Any], canon: Any) -> Dict[str, Any]:
    """A DIALECT statement's Neo4j text is rejected by FalkorDB: that rejection is the right answer (the form comparison is a later step).
    Only an engine refusal of the text counts; any other failure leaves the statement unproven and fails the run."""
    runs = canon.bind_runs(dict(s, rule=None), None)
    label, params = runs[0]
    try:
        fn._invoke({"op": "query", "graph": fn.graph, "cypher": s["statement"], "params": dict(params, after="", page=1), "read_only": True})
        return {"id": i, "result": "accepted_unexpectedly"}
    except Exception as exc:  # noqa: BLE001
        text = f"{type(exc).__name__}: {exc}"
        if is_engine_refusal(getattr(exc, "error_message", None) or str(exc), getattr(exc, "error_type", None)):
            return {"id": i, "result": "rejected_as_expected", "error": text[:200]}
        return {"id": i, "result": "not_an_engine_refusal", "error": text[:200]}


EARLY_COMPARISON_SUFFIX = "-comparison"      # only the log-group STREAM keeps it; the function's evidence op takes a run id of exactly 32 hex characters


def early_comparison_emit(command: str, run_id: str, evidence: Dict[str, Any], log_group: Optional[str], stream: Optional[str], sink: str,
                          fn: Any, emitter: Optional[Callable[..., None]] = None, new_id: Optional[Callable[[], str]] = None) -> Dict[str, Any]:
    """ENC-TSK-T87-0V: the digest comparison is written as its OWN document, right after read_compare returns and before the informative checks (which can
    run long). The function's evidence op accepts a run id only when it is exactly 32 characters of 0-9a-f (graph-function.yaml, handler), so the early
    document gets an id of its own (uuid4 hex) and names the run in parent_run_id; the full document written at the end records that id in
    early_comparison_emit.run_id. Both ids are printed in ONE line at the moment of the early emit, so the document can be found even if the job is stopped
    before the full document exists. The command stays the same. A failure of this emit is returned (and recorded in the full document) and never stops
    the run."""
    import uuid

    rid = (new_id or (lambda: uuid.uuid4().hex))()
    print(f"[EARLY-COMPARISON] command={command} parent_run_id={run_id} early_run_id={rid}", flush=True)
    try:
        doc = dict(evidence)
        doc["early_comparison_document"] = True
        doc["parent_run_id"] = run_id
        doc["run_id"] = rid
        (emitter or emit_read_compare)(command, rid, doc, log_group, stream=(stream + EARLY_COMPARISON_SUFFIX) if stream else None, sink=sink, fn=fn)
        return {"ok": True, "run_id": rid, "parent_run_id": run_id}
    except Exception as exc:  # noqa: BLE001 - recorded, never stops the run
        return {"ok": False, "run_id": rid, "parent_run_id": run_id, "error": f"{type(exc).__name__}: {str(exc)[:300]}"}


# ------------------------------------------------------------------------------------------------
# ENC-TSK-T85-1C: live keyword parity on the ONE production export io allowed (the 2026-12-22 export, read once, loaded into its own gamma key,
# emptied at the end). The workflow file is not edited: the KEY NAME selects the mode, as with the index option sets.
#   * Only the exact key rehearsal-99999999 with run_ts 20261222T030041Z reads neo4j-backups/prod/ and accepts a manifest with env prod, and
#     only for export-load and compare-graphs. Every other combination is exactly what it was.
#   * Vectors: skip only (a real load with any other value is refused). source.host is left out of the evidence.
#   * The job log is public and the graph function's log is not private enough for row content: every statement goes through op transaction
#     (which returns an engine error as text in its reply instead of raising, so the runtime never logs it), and every engine or function error
#     reaches the job log by TYPE only. No title can reach stdout, stderr, the evidence or an error text.
#   * compare-graphs on that key runs ONLY the keyword parity: rows read, records indexed, the top 20 record ids per anchor. It is not the V2 gate and
#     says so; it runs none of the other V2 parts and does not compare the graph with the export.
# ------------------------------------------------------------------------------------------------
PARITY_KEY = "rehearsal-99999999"
PARITY_RUN_TS = "20261222T030041Z"
PARITY_PREFIX = "neo4j-backups/prod/"
PARITY_PLANE = "prod"
PARITY_COMMANDS = ("export-load", "compare-graphs")
DEFAULT_BUCKET = "enceladus-356364570033-us-west-2-an"
DEFAULT_PREFIX = "neo4j-backups/gamma/"
KW_PARITY_PAGE = 500


class WithheldError(RuntimeError):
    """An engine or function error whose text is withheld: it can hold the statement's parameters (titles). Its own message is safe to print."""


def parity_mode(graph: str, run_ts: str) -> bool:
    return graph == PARITY_KEY and run_ts == PARITY_RUN_TS


def parity_refusal(command: str, graph: str, run_ts: str, vectors: str = "", dry_run: bool = False, bucket: str = DEFAULT_BUCKET,
                   prefix: str = DEFAULT_PREFIX) -> Optional[str]:
    """Why a parity-key run is refused, or None. Only called for the exact key and run_ts."""
    if not parity_mode(graph, run_ts):
        return None
    if command not in PARITY_COMMANDS:
        return f"the production export is read by {' and '.join(PARITY_COMMANDS)} only, not by {command}"
    if bucket != DEFAULT_BUCKET or prefix.rstrip("/") + "/" != DEFAULT_PREFIX:
        return "the production export is read from the fixed prefix only: no other bucket or prefix is accepted with this key"
    if command == "export-load" and not dry_run and vectors != "skip":
        return "the production export is loaded with vectors skip only"
    if command == "export-load" and dry_run and vectors not in ("", "skip"):
        return "the production export is loaded with vectors skip only"
    return None


class SafeGraphFunction(GraphFunction):
    """The graph function for the production-export key: every statement goes through op transaction and no engine or function error text is passed on."""

    def _boto_invoke(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        import boto3
        from botocore.config import Config

        client = boto3.client("lambda", config=Config(retries={"total_max_attempts": 1}, read_timeout=60, connect_timeout=5))
        resp = client.invoke(FunctionName=self.name, InvocationType="RequestResponse", Payload=json.dumps(payload, default=str).encode())
        raw = resp["Payload"].read()
        if resp.get("FunctionError"):
            kind = ""
            try:
                kind = str(json.loads(raw).get("errorType") or "")[:60]
            except Exception:  # noqa: BLE001
                pass
            raise WithheldError(f"graph function error ({kind or 'type unknown'}); its text is withheld")
        return json.loads(raw or b"{}")

    def query(self, cypher: str, params: Optional[Dict[str, Any]] = None, graph: Optional[str] = None) -> List[Dict[str, Any]]:
        self.calls += 1
        body = self._invoke({"op": "transaction", "graph": graph or self.graph, "statements": [{"query": cypher, "params": params or {}}]})
        if not isinstance(body, dict) or body.get("error") or not isinstance(body.get("results"), list) or not body["results"]:
            raise WithheldError("the graph function gave no result for a statement (reply too large or malformed)")
        res = body["results"][0]
        if not isinstance(res, dict) or "error" in res:
            raise WithheldError("the engine refused a statement; its text is withheld")
        header = [h[1] if isinstance(h, (list, tuple)) and len(h) > 1 else h for h in res.get("header") or []]
        return [dict(zip(header, row)) for row in res.get("rows") or []]


def _keyword_scorer_module() -> Any:
    import importlib.util

    if "keyword_scorer" in sys.modules:
        return sys.modules["keyword_scorer"]
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.normpath(os.path.join(here, "..", "..", "backend", "lambda", "graph_query_api", "keyword_scorer.py"))
    spec = importlib.util.spec_from_file_location("keyword_scorer", path)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    sys.modules["keyword_scorer"] = mod
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def keyword_load_statement() -> str:
    """The statement the keyword index is built from (graph_query_api's _KW_LOAD_PAGE_CYPHER), taken from that file's own text so that this proof
    and the function cannot drift apart: the assignment is evaluated with the real scorer module and formatted without the 'since' clause."""
    import ast

    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.normpath(os.path.join(here, "..", "..", "backend", "lambda", "graph_query_api", "lambda_function.py"))
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "_KW_LOAD_PAGE_CYPHER" for t in node.targets):
            text = eval(compile(ast.Expression(node.value), path, "eval"), {"_keyword_scorer": _keyword_scorer_module()})  # noqa: S307 - our own file
            return text.format(since="")
    raise RuntimeError("_KW_LOAD_PAGE_CYPHER was not found in graph_query_api/lambda_function.py")


# What the public job log may carry in parity mode: a FIXED list. Every other field of an evidence document goes through the function sink only, so a
# field added later, or one nobody thought of, can never reach the log. Scalars only (and the two small count maps); a list or any other value of an
# allowed name is replaced by its count or left out.
PARITY_PUBLIC_FIELDS = (
    "command", "part", "run_id", "graph", "dry_run", "parity_key", "export_run_ts", "v2_gate", "passed", "could_not_run", "error_type",
    "rows_read", "records_indexed", "anchors_scored", "not_scored_count", "scorer_sha256", "anchor_removed_from_its_list", "no_row_content",
    "not_loaded_count", "nodes_not_loaded_count", "relationships_unexplained", "existing_nodes_in_target", "target_is_empty", "export_consistent",
    "vectors_mode", "evaluator_ms", "ms", "elapsed_ms")
PARITY_PUBLIC_COUNT_MAPS = ("export_rows", "graph_counts")      # {"nodes": n, "relationships": n}: integers only
PARITY_LIST_COUNTS = {"not_scored": "not_scored_count", "not_loaded": "not_loaded_count", "nodes_not_loaded": "nodes_not_loaded_count"}


def parity_public_view(evidence: Dict[str, Any]) -> Dict[str, Any]:
    """The public (job log) form of a parity-mode evidence document: only the fixed allowed fields, scalars and the two count maps. Lists of record
    or element ids become counts; everything else is left out and only its NAME is listed (withheld_fields)."""
    public: Dict[str, Any] = {}
    for key in PARITY_PUBLIC_FIELDS:
        v = evidence.get(key)
        if key in evidence and (v is None or isinstance(v, (bool, int, float)) or (isinstance(v, str) and len(v) <= 200)):
            public[key] = v
    for key in PARITY_PUBLIC_COUNT_MAPS:
        v = evidence.get(key)
        if isinstance(v, dict) and all(isinstance(x, int) and not isinstance(x, bool) for x in v.values()):
            public[key] = dict(v)
    for lst, count_key in PARITY_LIST_COUNTS.items():
        if isinstance(evidence.get(lst), list):
            public[count_key] = len(evidence[lst])
    public["record_ids_in_this_document"] = False
    public["withheld_fields"] = sorted(str(k) for k in evidence if k not in public)
    return public


def keyword_parity_prod(fn: "GraphFunction", run_id: str) -> Dict[str, Any]:
    """Rows read, records indexed and the top 20 record ids for each of the 40 anchors from the in-process keyword scorer, over the rows of this key
    read with the function's own load statement. No title or other row content is in the result. This is NOT the V2 gate and says so."""
    ks = _keyword_scorer_module()
    cypher = keyword_load_statement()
    rows: Dict[str, Dict[str, Any]] = {}
    read, after = 0, 0
    while True:
        batch = fn.query(cypher, {"after": after, "page": KW_PARITY_PAGE})
        read += len(batch)
        for r in batch:
            rid = r.get("rid")
            prev = rows.get(rid)
            if not rid or (prev and str(prev.get("updated_at") or "") >= str(r.get("updated_at") or "")):
                continue   # same rule as the function's _keyword_index: the newer node wins, on a tie the first
            rows[rid] = r
        if len(batch) < KW_PARITY_PAGE:
            break
        after = int(batch[-1]["eid"]) + 1
    index = ks.KeywordIndex(rows)
    anchors: Dict[str, Any] = {}
    not_scored: List[str] = []
    for a in V2_ANCHORS:
        row = rows.get(a)
        if row is None:
            not_scored.append(a)
            continue
        intent = row.get("intent") if isinstance(row.get("intent"), str) else ""
        query = " ".join(f"{row.get('title') or ''} {intent}".split())[:300].strip()
        anchors[a] = {"top20": [r for r, _s in index.search(query, str(row.get("project_id") or ""), limit=V2_KEYWORD_TOP + 1) if r != a][:V2_KEYWORD_TOP]}
    import hashlib

    with open(ks.__file__, "rb") as fh:
        scorer_sha = hashlib.sha256(fh.read()).hexdigest()
    return {"command": "compare-graphs", "part": "keyword-parity", "run_id": run_id, "graph": fn.graph, "export_run_ts": PARITY_RUN_TS,
            "v2_gate": "not evaluated: this run reads the keyword part only and does not claim the V2 gate",
            "rows_read": read, "records_indexed": len(rows), "anchors_scored": len(anchors), "not_scored": not_scored,
            "scorer_sha256": scorer_sha, "anchor_removed_from_its_list": True, "anchors": anchors, "no_row_content": True, "passed": None}


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("probe", "statement-run", "export-load", "ensure-vector-indexes", "read-compare"):
        s = sub.add_parser(name)
        s.add_argument("--plane", required=True, choices=["gamma"], help="gamma only; production is not touched")
        s.add_argument("--graph", required=True, help="graph key to use; export-load loads into this key")
        s.add_argument("--evidence-log-group", default="")
        s.add_argument("--evidence-stream", default="", help="default <command>/<run_id>")
        s.add_argument("--evidence-sink", default="stdout", choices=["stdout", "log-group", "function"],
                       help="stdout always prints; function sends chunks through op=evidence of the graph function "
                            "(its own log group, prefix GRAPH_EVIDENCE); log-group needs --evidence-log-group")
    se = sub.add_parser("empty-graph")
    se.add_argument("--plane", required=True, choices=["gamma"], help="gamma only")
    se.add_argument("--graph", required=True, help="graph key to empty")
    se.add_argument("--confirm-graph", default="", help="the same key again; the command refuses unless they match")
    se.add_argument("--apply", action="store_true", help="delete; without it the command only counts (the default)")
    se.add_argument("--trial", action="store_true",
                    help="prove the delete path: on an EMPTY scratch key left by statement-run or probe only, seed 250 nodes, "
                         "empty them in batches of 100, read 0 and 0")
    se.add_argument("--evidence-log-group", default="")
    se.add_argument("--evidence-stream", default="")
    se.add_argument("--evidence-sink", default="stdout", choices=["stdout", "log-group", "function"])
    sj = sub.add_parser("delete-junk-nodes")
    sj.add_argument("--plane", required=True, choices=["gamma"], help="gamma only")
    sj.add_argument("--graph", required=True, help="graph key")
    sj.add_argument("--apply", action="store_true", help="delete; without it the command only lists (the default)")
    sj.add_argument("--confirm-graph", default="", help="with --apply: the graph key typed a second time")
    sj.add_argument("--digest", default="", help="with --apply: the digest a dry run printed (selected.digest)")
    sj.add_argument("--evidence-log-group", default="")
    sj.add_argument("--evidence-stream", default="")
    sj.add_argument("--evidence-sink", default="stdout", choices=["stdout", "log-group", "function"])
    si = sub.add_parser("ensure-indexes", help="ordinary indexes. ORDER after a load: ensure-indexes FIRST, then ensure-vector-indexes: an ordinary "
                        "index on a label may set the whole label row (a vector index on it included) back to under construction, and a vector "
                        "search counts only after its row is OPERATIONAL again")
    si.add_argument("--plane", required=True, choices=["gamma"], help="gamma only")
    si.add_argument("--graph", required=True, help="graph key whose ordinary indexes are ensured")
    si.add_argument("--apply", action="store_true", help="create the missing indexes; without it the command only reports (the default)")
    si.add_argument("--golden-only", action="store_true",
                    help="do not read the export's schema.json: only the lookup keys of the pre-seam statements (an explicit choice)")
    si.add_argument("--bucket", default="enceladus-356364570033-us-west-2-an")
    si.add_argument("--prefix", default="neo4j-backups/gamma/")
    si.add_argument("--evidence-log-group", default="")
    si.add_argument("--evidence-stream", default="")
    si.add_argument("--evidence-sink", default="stdout", choices=["stdout", "log-group", "function"])
    sr = sub.add_parser("repair-from-export")
    sr.add_argument("--plane", required=True, choices=["gamma"], help="gamma only")
    sr.add_argument("--graph", required=True)
    sr.add_argument("--confirm-graph", default="", help="with --apply: the graph key typed a second time")
    sr.add_argument("--switch-time", default="", help="when dual-write was switched on, UTC (YYYYMMDDTHHMMSSZ or YYYY-MM-DDTHH:MM:SSZ). With --apply it "
                    "is required and the run is refused when the export STARTED earlier; a dry run with it prints whether the export starts after the switch")
    sr.add_argument("--updates-digest", default="", help="with --apply: the digest of the relationship property updates a dry run printed "
                    "(relationship_property_updates.digest). Empty: no property update is written (reported as not_confirmed); given: it must equal "
                    "this run's own plan, checked before any write, and is refused above the number of updates the evidence lists")
    sr.add_argument("--sync-log-checked-through", default="", help="ENC-ISS-A23: the UTC time up to which graph sync's log was read for dual-write writes after the "
                    "export start (--exclude-ids is its answer). Without it a node without a time property that differs is HELD, never planned as an update.")
    sr.add_argument("--exclude-ids", default="", help="comma-separated ids of nodes without a time property that graph sync's log shows dual-write touched "
                    "after the export start (Label:key or the bare key): they are left out of the plan")
    sr.add_argument("--flow-weights", action="store_true",
                    help="ENC-TSK-T87-0M, off by default: run ONLY the flow-weight repair: set flow_weight on existing relationships and the flow_weight_refresh marker "
                         "watermark and last_refresh to the export's values (a dry run without --apply prints the counts and writes nothing; refused when a "
                         "refresh cycle ran since the export)")
    sr.add_argument("--apply", action="store_true",
                    help="write what is missing or different from the export; without it the command only reports. RULE: every apply needs a "
                         "dry run directly before it and the lead's word on that dry run's numbers (an edge deleted after the export between "
                         "two unchanged nodes would come back). The write itself holds back any node or end node newer than the export start")
    sr.add_argument("--bucket", default="enceladus-356364570033-us-west-2-an")
    sr.add_argument("--prefix", default="neo4j-backups/gamma/")
    sr.add_argument("--evidence-log-group", default="")
    sr.add_argument("--evidence-stream", default="")
    sr.add_argument("--evidence-sink", default="stdout", choices=["stdout", "log-group", "function"])
    sc = sub.add_parser("compare-graphs")
    sc.add_argument("--plane", required=True, choices=["gamma"], help="gamma only")
    sc.add_argument("--graph", required=True, help="graph key compared with the export (read only on both sides)")
    sc.add_argument("--bucket", default="enceladus-356364570033-us-west-2-an")
    sc.add_argument("--prefix", default="neo4j-backups/gamma/")
    sc.add_argument("--run-ts", default="", help="compare with this stored run (YYYYMMDDTHHMMSSZ) instead of the latest one")
    sc.add_argument("--flow-weight-mode", default="strict", choices=list(FLOW_MODES),
                    help="strict (default): the flow-weight properties (flow_weight, last_watermark_epoch_ms, last_refresh) must read 0 differences, "
                         "which is what a load against the export it was loaded from requires; info: the count is printed and does not decide "
                         "(the nightly comparison during dual-write, where Neo4j's refresh rewrites them)")
    sc.add_argument("--evidence-log-group", default="")
    sc.add_argument("--evidence-stream", default="")
    sc.add_argument("--evidence-sink", default="stdout", choices=["stdout", "log-group", "function"])
    sub.choices["read-compare"].add_argument("--bucket", default="enceladus-356364570033-us-west-2-an")
    sub.choices["read-compare"].add_argument("--prefix", default="neo4j-backups/gamma/")
    sub.choices["export-load"].add_argument("--bucket", default="enceladus-356364570033-us-west-2-an")
    sub.choices["export-load"].add_argument("--prefix", default="neo4j-backups/gamma/")
    sub.choices["export-load"].add_argument("--dry-run", action="store_true")
    sub.choices["export-load"].add_argument("--run-ts", default="", help="load this stored run (YYYYMMDDTHHMMSSZ) instead of the latest one")
    sub.choices["read-compare"].add_argument("--run-ts", default="", help="ENC-TSK-T87-1F: take the export vectors of vector_top_k and pair_set_exact from this stored run (YYYYMMDDTHHMMSSZ) "
                                             "instead of the latest one: a rehearsal key loaded from that run is judged against the same vectors")
    sub.choices["export-load"].add_argument("--vectors", default="", choices=["", "vecf32", "plain", "skip"],
                                            help="what to do with embedding-like properties; required when present")
    a = p.parse_args(argv)
    if not PLANE_RE.match(a.plane) or not GRAPH_RE.match(a.graph):
        print("refused: plane or graph name is not valid", file=sys.stderr)
        return 2
    run_id = uuid.uuid4().hex
    parity = parity_mode(a.graph, getattr(a, "run_ts", "") or "")
    if parity:   # ENC-TSK-T85-1C
        why = parity_refusal(a.cmd, a.graph, a.run_ts, getattr(a, "vectors", "") or "", bool(getattr(a, "dry_run", False)),
                             getattr(a, "bucket", DEFAULT_BUCKET), getattr(a, "prefix", DEFAULT_PREFIX))
        if why:
            print(f"refused: {why}", file=sys.stderr)
            return 2
        a.prefix = PARITY_PREFIX
    fn = SafeGraphFunction(a.plane, a.graph) if parity else GraphFunction(a.plane, a.graph)
    if a.cmd == "empty-graph":
        try:
            guards = empty_graph_guards(a.graph, a.confirm_graph)
            if a.trial and not TRIAL_KEY_RE.match(a.graph):
                raise EmptyRefused("--trial runs only on a scratch key left by statement-run or probe")
        except EmptyRefused as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 2
    if a.cmd == "delete-junk-nodes" and a.apply and (a.confirm_graph != a.graph or not DIGEST_RE.fullmatch(a.digest)):
        print("refused: a delete needs --confirm-graph equal to --graph and --digest from a dry run", file=sys.stderr)
        return 2
    try:
        if a.cmd == "delete-junk-nodes":
            fn.health()
            evidence = delete_junk_nodes(fn, run_id, a.apply, a.digest)
        elif a.cmd == "empty-graph":
            fn.health()
            evidence = empty_graph_trial(fn, run_id) if a.trial else empty_graph(fn, run_id, a.apply)
            evidence["guards"] = guards
        elif a.cmd == "probe":
            evidence = probe(fn, run_id)
        elif a.cmd == "ensure-indexes":
            try:
                vset = vector_set_for_key(a.graph)
            except VectorSetRefused as exc:
                print(f"refused: {exc}", file=sys.stderr)
                return 2
            fn.health()
            golden = os.path.join(os.path.dirname(os.path.abspath(__file__)), GOLDEN_REL)
            summary = None
            neo4j_doc = None  # --golden-only reads nothing from S3 (an explicit choice), the Neo4j side included
            if not a.golden_only:
                import boto3

                summary = read_source_schema(boto3.client("s3"), a.bucket, a.prefix.rstrip("/") + "/", "gamma")
                neo4j_doc = read_neo4j_index_doc(boto3.client("s3"), a.bucket, a.prefix)
            evidence = ensure_indexes(fn, load_shapes(golden), summary, apply=a.apply, vector_set=vset, neo4j_doc=neo4j_doc)
            evidence["run_id"] = run_id
        elif a.cmd == "repair-from-export":
            if a.apply:
                try:
                    evidence_guards = repair_guards(a.graph, a.confirm_graph)
                except EmptyRefused as exc:
                    print(f"refused: {exc}", file=sys.stderr)
                    return 2
            fn.health()
            import boto3

            try:
                evidence = repair_from_export(fn, boto3.client("s3"), a.bucket, a.prefix.rstrip("/") + "/", run_id, apply=a.apply,
                                              switch_time=a.switch_time or None, updates_digest=a.updates_digest or None,
                                              exclude_ids=[x for x in a.exclude_ids.split(",") if x.strip()],
                                              sync_log_checked_through=a.sync_log_checked_through or None, flow_weights=a.flow_weights)
            except EmptyRefused as exc:
                print(f"refused: {exc}", file=sys.stderr)
                return 2
            if a.apply:
                evidence["guards"] = evidence_guards
        elif a.cmd == "compare-graphs":
            fn.health()
            import boto3

            s3c = boto3.client("s3")
            if parity:   # the keyword part only, ids and counts only; no comparison with the export, no other V2 part
                evidence = keyword_parity_prod(fn, run_id)
            else:
                evidence = compare_graphs(fn, s3c, a.bucket, a.prefix.rstrip("/") + "/", run_id, flow_weight_mode=a.flow_weight_mode,
                                          run_ts=a.run_ts)
            if not parity and not is_live_key(a.graph):  # ENC-TSK-T86-0A to 0D: a rehearsal key also proves V2, as its own evidence document
                # The comparison's evidence is written first, always: whatever the V2 part does, it cannot take a finished comparison with it.
                # An exception in the V2 part is a V2 document with passed false and the error type, and the run ends red.
                # The V2 document has an id of its own (uuid4 hex: the function's evidence op takes exactly 32 characters of 0-9a-f) and names this run in
                # parent_run_id, like the early comparison document; one printed line names both ids, before any V2 work starts.
                v2_run_id = uuid.uuid4().hex
                print(f"[V2-DOCUMENT] command={a.cmd} parent_run_id={run_id} v2_run_id={v2_run_id}", flush=True)
                try:
                    v2_export = read_export(s3c, a.bucket, a.prefix.rstrip("/") + "/", "gamma", a.run_ts)
                    kw_ref, kw_where = find_keyword_reference(s3c, a.bucket, a.prefix.rstrip("/") + "/", v2_export[0])
                    try:  # the Neo4j digest of the same night proves the evaluator once; absent or stale it is said, never guessed
                        n_meta, n_stmts = _neo4j_digest(s3c, a.bucket, a.prefix.rstrip("/") + "/")
                    except Exception as exc:  # noqa: BLE001
                        n_meta, n_stmts = {"unavailable": f"{type(exc).__name__}: {str(exc)[:160]}"}, None
                    proof_loader, proof_info = None, None
                    if n_stmts is not None:    # ENC-TSK-T86: the evaluator proves itself on the Neo4j export next after the digest, in this same run
                        tested_ts = str((v2_export[0].get("latest") or {}).get("run_ts") or a.run_ts or "")
                        p_ts, p_note, p_source = find_proof_export_run(s3c, a.bucket, a.prefix.rstrip("/") + "/", str(n_meta.get("event_time") or ""),
                                                                      str(n_meta.get("run_id") or ""))
                        if p_ts is None:
                            proof_info = {"unavailable": p_note, "source": p_source}
                        elif p_ts == tested_ts:
                            proof_info = {"run_ts": p_ts, "same_export_as_the_test": True, "note": p_note, "source": p_source}
                        else:
                            proof_info = {"run_ts": p_ts, "note": p_note, "source": p_source, "tested_export": tested_ts or "latest"}
                            proof_loader = lambda ts=p_ts: read_export(s3c, a.bucket, a.prefix.rstrip("/") + "/", "gamma", ts)  # noqa: E731
                    evidence_v2 = prove_v2(fn, v2_export, v2_run_id, kw_ref, kw_where, n_stmts, n_meta, proof_export=proof_loader, proof_info=proof_info)
                    evidence_v2["run_id"], evidence_v2["parent_run_id"] = v2_run_id, run_id    # the id printed is the id written
                except Exception as exc:  # noqa: BLE001
                    evidence_v2 = {"command": "compare-graphs", "part": "v2", "run_id": v2_run_id, "parent_run_id": run_id, "graph": a.graph,
                                   "passed": False, "could_not_run": True, "error_type": type(exc).__name__, "error": str(exc)[:300]}
        elif a.cmd == "ensure-vector-indexes":
            try:
                set_name, set_options = vector_set_for_key(a.graph)
            except VectorSetRefused as exc:
                print(f"refused: {exc}", file=sys.stderr)
                return 2
            fn.health()
            evidence = ensure_vector_indexes(fn, set_name=set_name, options=set_options)
            evidence["run_id"] = run_id
        elif a.cmd == "statement-run":
            fn.health()
            evidence = statement_run(fn, run_id)
        elif a.cmd == "read-compare":
            fn.health()
            import boto3

            s3c = boto3.client("s3")
            export_run_ts = a.run_ts or run_ts_from_key(a.graph)      # ENC-TSK-T87-1F
            evidence = read_compare(fn, s3c, a.bucket, a.prefix, run_id)
            evidence["export_run_for_vectors"] = export_run_ts or "latest"
            evidence["early_comparison_emit"] = early_comparison_emit(a.cmd, run_id, evidence, a.evidence_log_group or None, a.evidence_stream or None, a.evidence_sink, fn)
            read_cache: Dict[str, Any] = {}
            try:  # ENC-TSK-T87-0Q: informative and read only; it never changes "passed"
                read_cache["Task"] = read_label_nodes(fn, "Task", "enceladus")        # read once, used by vector_top_k and by the pair set below
                task_export_vectors = export_vectors_for(s3c, a.bucket, a.prefix.rstrip("/") + "/", "Task", "enceladus", export_run_ts)
                evidence["vector_top_k"] = vector_top_k_evidence(fn, "Task", "enceladus", task_export_vectors, nodes_read=read_cache["Task"])
            except Exception as exc:  # noqa: BLE001
                evidence["vector_top_k"] = {"error": f"{type(exc).__name__}: {str(exc)[:300]}"}
                read_cache.pop("Task", None)
            components: Dict[str, Any] = {}
            try:  # ENC-TSK-T87-0U: the exact pair set of every label against the reader's own pairs and the export's; informative, own budget
                evidence["pair_set_exact"] = pair_set_evidence(
                    fn, "enceladus", fn_nodes=read_cache,
                    export_nodes=export_label_nodes(s3c, a.bucket, a.prefix.rstrip("/") + "/", list(_dedup_module().DEFAULT_LABEL_VECTOR_INDEXES), export_run_ts),
                    components_out=components)
            except Exception as exc:  # noqa: BLE001
                evidence["pair_set_exact"] = {"error": f"{type(exc).__name__}: {str(exc)[:300]}"}
            try:  # ENC-TSK-T87-0Q criterion 3: Neo4j's own index list (vector-reference.json) against the exact list from the export's vectors; informative.
                # After the pair set: its largest component says which sampled nodes lie inside and outside it.
                evidence["vector_reference"] = vector_reference_evidence(s3c, a.bucket, a.prefix.rstrip("/") + "/", export_run_ts, components.get("Task"), fn)
            except Exception as exc:  # noqa: BLE001
                evidence["vector_reference"] = {"error": f"{type(exc).__name__}: {str(exc)[:300]}"}
            try:  # ENC-TSK-T87-0S: the largest real answer of the reader's chunked node read; informative, read only
                evidence["largest_answer_read"] = largest_answer_evidence(fn, "enceladus")
            except Exception as exc:  # noqa: BLE001
                evidence["largest_answer_read"] = {"error": f"{type(exc).__name__}: {str(exc)[:300]}"}
            walk_t0 = time.monotonic()
            try:  # ENC-TSK-T87-1W: the present weighted walk beside its fixed-length form, same engine, same time; informative, read only
                evidence["walk_fixed_vs_present"] = walk_fixed_evidence(fn, "enceladus")
            except Exception as exc:  # noqa: BLE001
                evidence["walk_fixed_vs_present"] = {"error": f"{type(exc).__name__}: {str(exc)[:300]}"}
            walk_seconds = round(time.monotonic() - walk_t0, 1)
            texts_t0 = time.monotonic()
            try:  # ENC-TSK-T87-2B: the reads the readers really send, against the listed texts and against the export the key was loaded from; informative, read only
                evidence["reader_texts"] = reader_texts_evidence(fn, s3c, a.bucket, a.prefix, export_run_ts)
            except Exception as exc:  # noqa: BLE001
                evidence["reader_texts"] = {"error": f"{type(exc).__name__}: {str(exc)[:300]}"}
            evidence["informative_block_seconds"] = {"walk_fixed_vs_present": walk_seconds, "reader_texts": round(time.monotonic() - texts_t0, 1),
                                                     "sum": round(walk_seconds + (time.monotonic() - texts_t0), 1)}
        else:
            fn.health()
            import boto3

            evidence = export_load(fn, boto3.client("s3"), a.bucket, a.prefix, run_id, a.dry_run, a.vectors, run_ts=a.run_ts, parity=parity)
    except EmptyRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001
        # the production export: the job log is public, an error text can hold a title: type only (our own WithheldError text is safe)
        shown = str(exc) if (not parity or isinstance(exc, WithheldError)) else type(exc).__name__
        print(f"could not run: {shown}", file=sys.stderr)
        # A failure before any evidence (an S3 read denied, a missing file, a bad argument) was invisible to every session: the job
        # log is not readable by one. Send the error through the same evidence sink so it can be read from the function log.
        try:
            emit(a.cmd, run_id, {"command": a.cmd, "run_id": run_id, "graph": a.graph, "passed": False, "could_not_run": True,
                                 "error_type": type(exc).__name__, "error": shown[:800]},
                 a.evidence_log_group or None, stream=a.evidence_stream or None, sink=a.evidence_sink, fn=fn)
        except Exception as exc2:  # noqa: BLE001
            print(f"evidence sink failed too: {type(exc2).__name__ if parity else exc2}", file=sys.stderr)
        return 2
    try:
        if parity and a.cmd in PARITY_COMMANDS:
            # The job log is public: it gets the fixed allowed fields only. Everything else (lists of record and element ids, any field not named in
            # PARITY_PUBLIC_FIELDS) goes through the function sink alone; with any other sink it is written nowhere.
            public = parity_public_view(evidence)
            emit(a.cmd, run_id, public, None, sink="stdout")
            if a.evidence_sink == "function":
                emit(a.cmd, run_id, evidence, None, stream=a.evidence_stream or None, out=io.StringIO(), sink="function", fn=fn)
            elif public["withheld_fields"]:
                print("the withheld fields were not written: use --evidence-sink function for them", file=sys.stderr)
        elif a.cmd == "read-compare":
            emit_read_compare(a.cmd, run_id, evidence, a.evidence_log_group or None, a.evidence_stream or None, a.evidence_sink, fn)
        else:
            emit(a.cmd, run_id, evidence, a.evidence_log_group or None, stream=a.evidence_stream or None,
                 sink=a.evidence_sink, fn=fn)
    except Exception as exc:  # noqa: BLE001 - the result was printed; a lost sink is an inability to report
        print(f"evidence sink failed: {type(exc).__name__ if parity else exc}", file=sys.stderr)
        return 2
    if a.cmd == "compare-graphs" and not parity and not is_live_key(a.graph):  # the V2 proof is its own evidence document; a failure of either is a failure
        try:
            v2_stream = (a.evidence_stream + "-v2") if a.evidence_stream else None
            if "error" in evidence_v2:
                # The error text (cut to 300 characters) goes to the sink only: the public job log gets the document with the error type alone.
                public_v2 = {k: v for k, v in evidence_v2.items() if k != "error"}
                public_v2["error_text"] = "withheld from the job log; in the evidence sink"
                emit(a.cmd, evidence_v2["run_id"], public_v2, None, sink="stdout")
                if a.evidence_sink != "stdout":
                    emit(a.cmd, evidence_v2["run_id"], evidence_v2, a.evidence_log_group or None, stream=v2_stream, out=io.StringIO(), sink=a.evidence_sink, fn=fn)
            else:
                emit(a.cmd, evidence_v2["run_id"], evidence_v2, a.evidence_log_group or None, stream=v2_stream, sink=a.evidence_sink, fn=fn)
        except Exception as exc:  # noqa: BLE001
            print(f"evidence sink failed (V2): {exc}", file=sys.stderr)
            return 2
        if not evidence_v2.get("passed"):
            return 1
    return 0 if evidence.get("passed") in (True, None) else 1


if __name__ == "__main__":
    sys.exit(main())
