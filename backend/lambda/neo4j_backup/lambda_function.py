"""Neo4j AuraDB graph snapshot to S3 (ENC-TSK-Q61 / ENC-ISS-847).

Streams the whole graph out of AuraDB as gzip NDJSON, one record per line, into
a PRIVATE bucket, then commits the run with a manifest.

Why it was rewritten: the previous version loaded every node and relationship
into Python lists and then built one ``json.dumps(indent=2)`` string for a single
``put_object``. That OOMed the 512 MB function every night from 2026-08-17 and
wrote its output to the public site bucket. Nothing alerted on the missed backup.

Design
------
* Keyset-paged reads: one READ transaction per page of ``PAGE_SIZE`` rows,
  ordered by ``elementId`` and resumed with ``WHERE elementId(x) > $after``.
  Only the current page is ever held in memory.
* Each record is serialised to one JSON line, pushed through gzip into a
  disk-backed spool file in /tmp (the function has 2 GB of ephemeral storage),
  then handed to ``upload_fileobj`` which performs an S3 multipart upload.
* Per run, under ``s3://$BACKUP_BUCKET/$BACKUP_PREFIX$env/YYYY/MM/DD/<ts>/``:
  nodes.ndjson.gz, relationships.ndjson.gz, schema.json and, written LAST as
  the commit marker, manifest.json. A run without a manifest is incomplete.
* ``$BACKUP_PREFIX$env/latest.json`` is rewritten only after the manifest lands
  and points at the newest complete manifest.
* CloudWatch namespace ``EnceladusBackup`` (dimension ``Env``) receives
  ``Neo4jSnapshotSucceeded=1`` ONLY on success; the freshness alarm in
  05-monitoring.yaml treats a missing datapoint as breaching.
* ``{"dry_run": true}`` reads one page of nodes and one of relationships and
  writes nothing. It is the post-deploy canary.

Restore path: tools/backfill_graph.py re-projects from DynamoDB (source of
truth). This export is the audit/disaster-recovery copy of the projection,
including the vector properties and the schema (constraints and indexes).
"""
import base64
import gzip
import hashlib
import json
import logging
import os
import re
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import urlparse

import boto3

try:  # ENC-TSK-T87-0H criterion 4: shipped beside this file; a missing module only switches the gap report off
    import gap_report
except ImportError:  # pragma: no cover
    gap_report = None

logger = logging.getLogger()
logger.setLevel(logging.INFO)

EXPORT_VERSION = 1
PAGE_SIZE = 5000
METRIC_NAMESPACE = "EnceladusBackup"

DEFAULT_BACKUP_BUCKET = "enceladus-356364570033-us-west-2-an"
DEFAULT_BACKUP_PREFIX = "neo4j-backups/"
VALID_ENVS = ("prod", "gamma")

# The application-level identity of a node, in priority order. graph_sync MERGEs
# every governed record on ``record_id`` (tasks, issues, features, plans, lessons,
# documents, recipes, escalations, tools, agent identities...); ``:Project`` is the
# one exception and MERGEs on ``project_id``, so that is the final fallback.
# doc_id / id / item_id are carried for older or hand-written nodes.
STABLE_KEY_PROPS = ("record_id", "doc_id", "id", "item_id", "project_id")

_COALESCE_A = "coalesce(" + ", ".join("a.%s" % p for p in STABLE_KEY_PROPS) + ")"
_COALESCE_B = "coalesce(" + ", ".join("b.%s" % p for p in STABLE_KEY_PROPS) + ")"

NODE_PAGE_CYPHER = (
    "MATCH (n) WHERE elementId(n) > $after "
    "RETURN elementId(n) AS eid, labels(n) AS labels, properties(n) AS props "
    "ORDER BY eid LIMIT $page"
)
REL_PAGE_CYPHER = (
    "MATCH (a)-[r]->(b) WHERE elementId(r) > $after "
    "RETURN elementId(r) AS eid, type(r) AS type, properties(r) AS props, "
    "elementId(a) AS start_eid, elementId(b) AS end_eid, "
    "labels(a) AS start_labels, labels(b) AS end_labels, "
    + _COALESCE_A + " AS start_key, " + _COALESCE_B + " AS end_key "
    "ORDER BY eid LIMIT $page"
)

# ENC-TSK-T85-0J: the FalkorDB form of the two page queries. FalkorDB has no elementId; id() is its internal integer id, kept in the file as
# the string 'fk:<id>' so the loader (which only needs a non-empty string and matching start/end eids) reads it unchanged. The relationship
# query returns the same columns as the Neo4j one (same keys, same labels). With the engine at neo4j NOTHING below is used and the two
# statements above are byte for byte the pre-existing ones (the no-op snapshot test pins them).
# NEVER a negative id: the engine turns `id(n) > <negative number>` into an id seek and wraps the number to a huge unsigned value, so the
# first page of the first real run (statement run 51592622819) came back with 0 rows on a graph that held nodes. The pages therefore start
# at `id >= 0` and resume at `id >= last id + 1` (the parameter is named $min_id (not $from: FROM is a word of the query language), and it is never below 0).
NODE_PAGE_CYPHER_FALKORDB = (
    "MATCH (n) WHERE id(n) >= $min_id "
    "RETURN id(n) AS eid, labels(n) AS labels, properties(n) AS props "
    "ORDER BY eid LIMIT $page"
)
REL_PAGE_CYPHER_FALKORDB = (
    "MATCH (a)-[r]->(b) WHERE id(r) >= $min_id "
    "RETURN id(r) AS eid, type(r) AS type, properties(r) AS props, "
    "id(a) AS start_eid, id(b) AS end_eid, "
    "labels(a) AS start_labels, labels(b) AS end_labels, "
    + _COALESCE_A + " AS start_key, " + _COALESCE_B + " AS end_key "
    "ORDER BY eid LIMIT $page"
)
FALKORDB_NODE_PAGE = 200      # nodes carry titles, descriptions and a 256-float embedding: about 5 KB a row
FALKORDB_REL_PAGE = 1000
RESPONSE_LIMIT_BYTES = 6291556  # a synchronous Lambda response may not exceed this
NEAR_LIMIT = 0.8                # an answer above this share of the limit halves the page size for the pages after it
EXPORT_ATTEMPTS = 2             # a FalkorDB export that fails its consistency check is repeated once, time allowing
FALKORDB_SUBDIR = "falkordb/"   # under <prefix><env>/, so the plane's read grant on neo4j-backups/<env>/* covers it and latest.json is its own


class PageTooLarge(RuntimeError):
    """A single row does not fit in one function response: the export cannot be written, and says so (never a cut page)."""


# S3 multipart tuning. Concurrency x chunk size bounds the buffered bytes.
_MULTIPART_BYTES = 8 * 1024 * 1024
_UPLOAD_CONCURRENCY = 4

_secretsmanager = None
_neo4j_creds = None
_s3_client = None
_cloudwatch = None


class BackupError(RuntimeError):
    """Raised for any failed export; the message carries the failing stage."""

    def __init__(self, stage, message):
        super().__init__("neo4j snapshot failed at stage=%s: %s" % (stage, message))
        self.stage = stage


class _Stage:
    """Mutable cursor so the top-level handler can report where a run died."""

    def __init__(self):
        self.name = "init"

    def set(self, name):
        self.name = name


# ---------------------------------------------------------------------------
# AWS clients and credentials
# ---------------------------------------------------------------------------

def _get_secrets():
    global _secretsmanager
    if _secretsmanager is None:
        _secretsmanager = boto3.client(
            "secretsmanager",
            region_name=os.environ.get("SECRETS_REGION", "us-west-2"),
        )
    return _secretsmanager


def _get_neo4j_credentials():
    global _neo4j_creds
    if _neo4j_creds is None:
        secret_name = os.environ.get(
            "NEO4J_SECRET_NAME", "enceladus/neo4j/auradb-credentials"
        )
        resp = _get_secrets().get_secret_value(SecretId=secret_name)
        _neo4j_creds = json.loads(resp["SecretString"])
    return _neo4j_creds


def _get_s3():
    global _s3_client
    if _s3_client is None:
        _s3_client = boto3.client("s3", region_name=os.environ.get("AWS_REGION", "us-west-2"))
    return _s3_client


def _get_cloudwatch():
    global _cloudwatch
    if _cloudwatch is None:
        _cloudwatch = boto3.client(
            "cloudwatch", region_name=os.environ.get("AWS_REGION", "us-west-2")
        )
    return _cloudwatch


def _source_engine(event=None):
    """Which graph this run exports. Neo4j unless the stage is falkordb, or the INVOCATION says source_engine=falkordb (the way to export the
    second engine while Neo4j is still the primary, for the round-trip proof). An invocation can ask for falkordb only where the function
    is wired to the graph function (FALKORDB_FUNCTION_NAME set); anywhere else it is an error, never a silent Neo4j export. No environment
    variable chooses the engine other than the stage itself."""
    asked = ((event or {}).get("source_engine") or "").strip().lower() if isinstance(event, dict) else ""
    if asked:
        if asked not in ("neo4j", "falkordb"):
            raise BackupError("config", "source_engine must be neo4j or falkordb, got %r" % asked)
        if asked == "falkordb" and not (os.environ.get("FALKORDB_FUNCTION_NAME") or os.environ.get("GRAPH_DUAL_WRITE_FUNCTION")):
            raise BackupError("config", "source_engine=falkordb needs FALKORDB_FUNCTION_NAME: this function is not wired to a graph function")
        return asked
    return "falkordb" if (os.environ.get("GRAPH_ENGINE") or "").strip().lower() == "falkordb" else "neo4j"


def _open_falkordb_reader():
    """A read-only repository over the plane's graph function (op=query) with a budget that covers a whole export; the function's own
    timeout is 30 s, so one read may take up to 25."""
    import graph_repo

    fn = (os.environ.get("GRAPH_DUAL_WRITE_FUNCTION") or os.environ.get("FALKORDB_FUNCTION_NAME") or "").strip()
    graph = os.environ.get("GRAPH_DUAL_WRITE_GRAPH", "").strip()
    if not fn or not graph:
        raise BackupError("connect", "falkordb export needs FALKORDB_FUNCTION_NAME and GRAPH_DUAL_WRITE_GRAPH")
    return graph_repo.FunctionReadRepository(fn, graph, read_timeout_s=25.0, budget_s=float(os.environ.get("BACKUP_READ_BUDGET_S", "780")))


def _open_driver(creds):
    """Open a neo4j 5.x driver. Imported lazily so tests need no driver package."""
    import graph_repo

    # ENC-TSK-V41-0E: named, never taken from GRAPH_ENGINE. After the flip the stage is falkordb, and a run that asked for Neo4j
    # (the second nightly, the way back) would otherwise export FalkorDB under the name of Neo4j.
    return graph_repo.open_repository(creds, engine="neo4j")


def _config():
    bucket = os.environ.get("BACKUP_BUCKET") or DEFAULT_BACKUP_BUCKET
    prefix = (os.environ.get("BACKUP_PREFIX") or DEFAULT_BACKUP_PREFIX).lstrip("/")
    if not prefix.endswith("/"):
        prefix += "/"
    env = os.environ.get("BACKUP_ENV")
    if not env:
        fn = os.environ.get("AWS_LAMBDA_FUNCTION_NAME", "")
        env = "gamma" if fn.endswith("-gamma") else "prod"
    if env not in VALID_ENVS:
        raise ValueError("BACKUP_ENV must be one of %s, got %r" % (VALID_ENVS, env))
    return {"bucket": bucket, "prefix": prefix, "env": env}


# ---------------------------------------------------------------------------
# Record shaping and serialisation
# ---------------------------------------------------------------------------

def stable_key(props):
    """Return (property_name, value) of the first present identity property.

    "Present" means non-null, the same rule Cypher's coalesce() applies in the
    relationship query, so node keys and relationship endpoint keys agree.
    """
    if props:
        for name in STABLE_KEY_PROPS:
            value = props.get(name)
            if value is not None:
                return name, value
    return None, None


def _json_default(obj):
    """Fallback for values the neo4j driver returns that json cannot encode."""
    iso = getattr(obj, "iso_format", None)  # neo4j.time Date/Time/DateTime/Duration
    if callable(iso):
        return iso()
    if isinstance(obj, (bytes, bytearray)):
        return {"$base64": base64.b64encode(bytes(obj)).decode("ascii")}
    if isinstance(obj, (set, frozenset)):
        return sorted(obj, key=str)
    return str(obj)


def _dumps(obj):
    return json.dumps(obj, default=_json_default, separators=(",", ":"), ensure_ascii=False)


class _HashingWriter:
    """Pass-through writer that hashes and counts the (compressed) bytes."""

    def __init__(self, raw):
        self._raw = raw
        self.sha256 = hashlib.sha256()
        self.size = 0

    def write(self, data):
        self.sha256.update(data)
        self.size += len(data)
        return self._raw.write(data)

    def flush(self):
        self._raw.flush()


class GzipNdjsonSpool:
    """Append JSON lines through gzip into a disk-backed file.

    Memory use is independent of record count: the gzip compressor holds a
    window, the spool lives on /tmp. ``finish()`` seals the stream and rewinds
    it for ``upload_fileobj``.
    """

    def __init__(self):
        self._file = tempfile.TemporaryFile()
        self._hasher = _HashingWriter(self._file)
        self._gz = gzip.GzipFile(fileobj=self._hasher, mode="wb", compresslevel=6, mtime=0)
        self.lines = 0
        self._sealed = False

    def write_record(self, record):
        self._gz.write(_dumps(record).encode("utf-8") + b"\n")
        self.lines += 1

    def finish(self):
        if not self._sealed:
            self._gz.close()
            self._file.flush()
            self._file.seek(0)
            self._sealed = True
        return self._file

    @property
    def size(self):
        return self._hasher.size

    @property
    def sha256(self):
        return self._hasher.sha256.hexdigest()

    def close(self):
        try:
            if not self._sealed:
                self._gz.close()
        finally:
            self._file.close()


# ---------------------------------------------------------------------------
# Keyset-paged reads
# ---------------------------------------------------------------------------

def _read_page(session, cypher, after, page_size):
    def _tx(tx):
        return [dict(rec) for rec in tx.run(cypher, after=after, page=page_size)]

    return session.execute_read(_tx)


def iter_pages(driver, cypher, page_size=PAGE_SIZE, database=None, max_pages=None):
    """Yield successive lists of at most ``page_size`` rows.

    A generator on purpose: the caller drains one page before the next read
    transaction is issued, so at most one page is resident. Each page is its own
    read transaction; ``eid`` of the last row seeds the next page.
    """
    if _is_falkordb(driver):
        yield from _iter_pages_falkordb(driver, cypher, page_size, max_pages)
        return
    after = ""
    pages = 0
    session_kwargs = {"database": database} if database else {}
    with driver.session(**session_kwargs) as session:
        while True:
            rows = _read_page(session, cypher, after, page_size)
            if not rows:
                return
            pages += 1
            yield rows
            if len(rows) < page_size or (max_pages is not None and pages >= max_pages):
                return
            after = rows[-1]["eid"]


def _is_falkordb(driver):
    return getattr(driver, "engine_name", "neo4j") == "falkordb"


def _eid(value):
    """The id as the file keeps it: Neo4j's elementId string unchanged; FalkorDB's integer id as 'fk:<id>'."""
    return "fk:%d" % value if isinstance(value, int) and not isinstance(value, bool) else value


def _too_big(exc):
    text = str(exc)
    return "ResponseSizeTooLarge" in text or "payload size exceeded" in text.lower()


def _iter_pages_falkordb(reader, cypher, page_rows, max_pages=None):
    """Keyset pages by integer id with a page size that follows the answer size: an answer above NEAR_LIMIT of the 6 MB limit halves
    the size of the pages after it; an answer REFUSED for size is read again from the same place with half the rows; a single row that
    is refused raises PageTooLarge. A page is never cut."""
    start = 0  # the first id the next page may carry; never negative (see NODE_PAGE_CYPHER_FALKORDB)
    pages = 0
    size = page_rows
    while True:
        try:
            rows = reader.read(cypher, {"min_id": start, "page": size})
        except Exception as exc:
            if not _too_big(exc):
                raise
            if size <= 1:
                raise PageTooLarge("one row does not fit in a function response (%d bytes limit)" % RESPONSE_LIMIT_BYTES) from exc
            size = max(1, size // 2)
            logger.warning("[WARN] page refused for size; repeating the page with %d rows", size)
            continue
        if not rows:
            return
        pages += 1
        yield rows
        if len(rows) < size or (max_pages is not None and pages >= max_pages):
            return
        start = rows[-1]["eid"] + 1
        if getattr(reader, "last_response_bytes", 0) > NEAR_LIMIT * RESPONSE_LIMIT_BYTES and size > 1:
            size = max(1, size // 2)
            logger.warning("[WARN] a page came near the response limit; the next pages have %d rows", size)


def node_record(row):
    props = row.get("props") or {}
    key_prop, key = stable_key(props)
    return {
        "eid": _eid(row["eid"]),
        "labels": list(row.get("labels") or []),
        "key_prop": key_prop,
        "key": key,
        "properties": props,
    }


def relationship_record(row):
    return {
        "eid": _eid(row["eid"]),
        "type": row["type"],
        "start_eid": _eid(row["start_eid"]),
        "end_eid": _eid(row["end_eid"]),
        "start_key": row.get("start_key"),
        "end_key": row.get("end_key"),
        "start_labels": list(row.get("start_labels") or []),
        "end_labels": list(row.get("end_labels") or []),
        "properties": row.get("props") or {},
    }


def export_nodes(driver, sink, page_size=PAGE_SIZE, database=None, max_pages=None, seen=None, eid_key=None):
    """Stream every node into ``sink(record)``. Returns (count, per_label_counts). ``seen`` (FalkorDB only) collects the distinct ids."""
    per_label = Counter()
    count = 0
    fk = _is_falkordb(driver)
    cypher = NODE_PAGE_CYPHER_FALKORDB if fk else NODE_PAGE_CYPHER
    page = FALKORDB_NODE_PAGE if fk else page_size
    for rows in iter_pages(driver, cypher, page, database, max_pages):
        for row in rows:
            rec = node_record(row)
            sink(rec)
            count += 1
            if seen is not None:
                seen.add(rec["eid"])
            if eid_key is not None:
                eid_key[rec["eid"]] = rec["key"]
            for label in rec["labels"]:
                per_label[label] += 1
    return count, dict(sorted(per_label.items()))


def export_relationships(driver, sink, page_size=PAGE_SIZE, database=None, max_pages=None, seen=None, eid_key=None, rel_check=None):
    """Stream every relationship into ``sink(record)``. Returns (count, per_type_counts)."""
    per_type = Counter()
    count = 0
    fk = _is_falkordb(driver)
    cypher = REL_PAGE_CYPHER_FALKORDB if fk else REL_PAGE_CYPHER
    page = FALKORDB_REL_PAGE if fk else page_size
    for rows in iter_pages(driver, cypher, page, database, max_pages):
        for row in rows:
            rec = relationship_record(row)
            sink(rec)
            count += 1
            if seen is not None:
                seen.add(rec["eid"])
            if eid_key is not None and rel_check is not None:
                # FalkorDB hands a deleted entity's id to a new one: a relationship exported after the node file may name an id that now
                # belongs to another node. The key the relationship row carries must be the key the node file holds for that id.
                for end in ("start", "end"):
                    e = rec[end + "_eid"]
                    if e not in eid_key:
                        rel_check["dangling"] = rel_check.get("dangling", 0) + 1
                    elif eid_key[e] != rec[end + "_key"]:
                        rel_check["key_mismatch"] = rel_check.get("key_mismatch", 0) + 1
            per_type[rec["type"]] += 1
    return count, dict(sorted(per_type.items()))


def collect_schema_falkordb(reader):
    """The FalkorDB form of the schema file, in the shape the plane's reader summarises (Neo4j-style index rows): CALL db.indexes() mapped to
    {name, type, entityType, labelsOrTypes, properties, state}. FalkorDB has no constraint listing the export reads: constraints are []."""
    rows = reader.read("CALL db.indexes()")
    indexes = []
    for r in rows:
        label = r.get("label")
        types = r.get("types") or {}
        for prop in (r.get("properties") or []):
            kinds = types.get(prop) or ["RANGE"]
            for kind in (kinds if isinstance(kinds, list) else [kinds]):  # one entry per property AND type: a label may hold a range and a vector index
                indexes.append({"name": "fk_%s_%s_%s" % (label, prop, str(kind).lower()), "type": str(kind).upper(),
                                "entityType": str(r.get("entitytype", "NODE")), "labelsOrTypes": [label] if label else None,
                                "properties": [prop], "state": r.get("status"), "options": (r.get("options") or {}).get(prop)})
    labels = [r["label"] for r in reader.read("CALL db.labels() YIELD label RETURN label")]
    rel_types = [r["relationshipType"] for r in reader.read("CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType")]
    return {
        "constraints": [],
        "indexes": indexes,
        "vector_indexes": [i for i in indexes if i["type"].upper() == "VECTOR"],
        "labels": sorted(labels),
        "relationship_types": sorted(rel_types),
        "server": {"version": None, "edition": "falkordb", "components": []},
        "stable_key_order": list(STABLE_KEY_PROPS),
    }


def collect_schema(driver, database=None):
    """SHOW CONSTRAINTS / INDEXES (vector index options included), inventories, version."""
    if _is_falkordb(driver):
        return collect_schema_falkordb(driver)
    session_kwargs = {"database": database} if database else {}
    with driver.session(**session_kwargs) as session:
        constraints = [dict(r) for r in session.run("SHOW CONSTRAINTS YIELD *")]
        indexes = [dict(r) for r in session.run("SHOW INDEXES YIELD *")]
        labels = [r["label"] for r in session.run("CALL db.labels() YIELD label RETURN label")]
        rel_types = [
            r["relationshipType"]
            for r in session.run(
                "CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType"
            )
        ]
        components = [
            dict(r)
            for r in session.run(
                "CALL dbms.components() YIELD name, versions, edition "
                "RETURN name, versions, edition"
            )
        ]
    server = next((c for c in components if c.get("name") == "Neo4j Kernel"), None)
    if server is None and components:
        server = components[0]
    versions = (server or {}).get("versions") or []
    return {
        "constraints": constraints,
        "indexes": indexes,
        "vector_indexes": [i for i in indexes if str(i.get("type", "")).upper() == "VECTOR"],
        "labels": sorted(labels),
        "relationship_types": sorted(rel_types),
        "server": {
            "version": versions[0] if versions else None,
            "edition": (server or {}).get("edition"),
            "components": components,
        },
        "stable_key_order": list(STABLE_KEY_PROPS),
    }


# ---------------------------------------------------------------------------
# S3 and metrics
# ---------------------------------------------------------------------------

def _upload_spool(s3, spool, bucket, key):
    from boto3.s3.transfer import TransferConfig

    fileobj = spool.finish()
    s3.upload_fileobj(
        Fileobj=fileobj,
        Bucket=bucket,
        Key=key,
        ExtraArgs={"ContentType": "application/x-ndjson"},
        Config=TransferConfig(
            multipart_threshold=_MULTIPART_BYTES,
            multipart_chunksize=_MULTIPART_BYTES,
            max_concurrency=_UPLOAD_CONCURRENCY,
        ),
    )
    return {
        "key": key,
        "bytes": spool.size,
        "sha256": spool.sha256,
        "lines": spool.lines,
    }


def _put_json(s3, bucket, key, document):
    body = (json.dumps(document, default=_json_default, indent=2, sort_keys=True) + "\n").encode(
        "utf-8"
    )
    s3.put_object(
        Bucket=bucket, Key=key, Body=body, ContentType="application/json"
    )
    return {"key": key, "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}


def _emit_metrics(env, total_bytes, node_count, rel_count):
    dims = [{"Name": "Env", "Value": env}]
    _get_cloudwatch().put_metric_data(
        Namespace=METRIC_NAMESPACE,
        MetricData=[
            {"MetricName": "Neo4jSnapshotSucceeded", "Dimensions": dims, "Value": 1, "Unit": "Count"},
            {"MetricName": "SnapshotBytes", "Dimensions": dims, "Value": total_bytes, "Unit": "Bytes"},
            {"MetricName": "NodeCount", "Dimensions": dims, "Value": node_count, "Unit": "Count"},
            {"MetricName": "RelCount", "Dimensions": dims, "Value": rel_count, "Unit": "Count"},
        ],
    )


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def _dry_run(driver, database, stage):
    """Canary: one page of each, serialised and discarded. Writes nothing."""
    stage.set("dry_run_nodes")
    sampled_nodes = 0

    def _discard(record):
        _dumps(record)

    sampled_nodes, _ = export_nodes(driver, _discard, PAGE_SIZE, database, max_pages=1)
    stage.set("dry_run_relationships")
    sampled_rels, _ = export_relationships(driver, _discard, PAGE_SIZE, database, max_pages=1)
    logger.info("[DRY-RUN] ok: %d nodes, %d relationships sampled", sampled_nodes, sampled_rels)
    return {
        "statusCode": 200,
        "ok": True,
        "dry_run": True,
        "nodes_sampled": sampled_nodes,
        "relationships_sampled": sampled_rels,
    }


def _resources(duration_s, time_limit_s, spool_bytes_max, attempts):
    """What the export used against the function's limits (FalkorDB exports only): time, peak memory, /tmp spool. Headroom = the share of
    the limit still free; the lead is told before dual-write when any is under 30 percent."""
    import resource
    import shutil

    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    rss_mb = rss / (1024.0 * 1024.0) if sys.platform == "darwin" else rss / 1024.0  # Linux reports kilobytes, macOS bytes
    try:
        mem_limit = float(os.environ.get("AWS_LAMBDA_FUNCTION_MEMORY_SIZE", "0")) or None
    except ValueError:
        mem_limit = None
    try:
        tmp_total = shutil.disk_usage(tempfile.gettempdir()).total / (1024.0 * 1024.0)
    except OSError:
        tmp_total = None
    spool_mb = spool_bytes_max / (1024.0 * 1024.0)

    def head(used, limit):
        return None if not limit else round(100.0 * (1.0 - used / limit), 1)

    return {"duration_s": round(duration_s, 1), "time_limit_s": time_limit_s, "time_headroom_pct": head(duration_s, time_limit_s),
            "max_rss_mb": round(rss_mb, 1), "memory_limit_mb": mem_limit, "memory_headroom_pct": head(rss_mb, mem_limit),
            "spool_mb_max_attempt": round(spool_mb, 1), "tmp_total_mb": None if tmp_total is None else round(tmp_total, 1),
            "tmp_headroom_pct": head(spool_mb, tmp_total), "attempts": attempts}


def _graph_counts(reader):
    n = reader.read("MATCH (n) RETURN count(n) AS c")
    r = reader.read("MATCH ()-[r]->() RETURN count(r) AS c")
    return {"nodes": int(n[0]["c"]) if n else -1, "relationships": int(r[0]["c"]) if r else -1}


def _consistency(before, after, distinct_nodes, distinct_rels, rows_nodes, rows_rels, rel_check=None):
    """Rows move under writes (a row can be read twice or missed at a page boundary). The distinct ids exported must lie inside the range
    the counts read before and after span, give or take no more than the change between those two counts; a row written twice (rows !=
    distinct ids) is red at once. A relationship whose end key differs from the key the node file holds for that id (an id handed to
    another node) is red at once; an end missing from the node file is counted and red above the change between the relationship counts.
    All counts and the verdict go into the manifest."""
    out = {"ok": True}
    for kind, distinct, rows in (("nodes", distinct_nodes, rows_nodes), ("relationships", distinct_rels, rows_rels)):
        b, a = before[kind], after[kind]
        lo, hi = min(a, b), max(a, b)
        change = hi - lo
        gap = lo - distinct if distinct < lo else (distinct - hi if distinct > hi else 0)
        ok = gap <= change and rows == distinct and b >= 0 and a >= 0
        out[kind] = {"count_before": b, "count_after": a, "rows_written": rows, "distinct_ids": distinct, "change_between_counts": change,
                     "gap_outside_range": gap, "ok": ok}
        out["ok"] = out["ok"] and ok
    rc = rel_check or {}
    mismatch, dangling = int(rc.get("key_mismatch", 0)), int(rc.get("dangling", 0))
    ends_ok = mismatch == 0 and dangling <= out["relationships"]["change_between_counts"]
    out["relationships"].update({"key_mismatch": mismatch, "dangling": dangling, "ends_ok": ends_ok})
    out["relationships"]["ok"] = out["relationships"]["ok"] and ends_ok
    out["ok"] = out["ok"] and ends_ok
    return out


GAP_REPORT_MIN_LEFT_S = 240.0   # the comparison reads the whole second graph once; with less time than this left it is skipped, said so
GAP_REPORT_KEY = "gap-report.json"
TRACKER_CHECK_KEY = "tracker-check.json"


def _gap_report_wanted(fk, cfg):
    """The morning-after gap report (ENC-TSK-T87-0H criterion 4) runs on the PRIMARY Neo4j nightly of gamma at stage dual-write, where the
    function is wired to the graph function (FALKORDB_FUNCTION_NAME, the right it already holds). Nowhere else; nothing new is created."""
    return (gap_report is not None and not fk and cfg.get("env") == "gamma"
            and (os.environ.get("GRAPH_ENGINE") or "").strip().lower() == "dual-write"
            and bool((os.environ.get("GRAPH_DUAL_WRITE_FUNCTION") or os.environ.get("FALKORDB_FUNCTION_NAME") or "").strip())
            and bool(os.environ.get("GRAPH_DUAL_WRITE_GRAPH", "").strip()))


def _collect(collector, add, rec):
    """Runs inside the export's record sink, so it NEVER raises: the first error switches collecting off for the rest of the run and drops
    what was collected. Only the error's type is kept (its message could carry record content)."""
    if collector.failed:
        return
    try:
        add(rec)
    except Exception as exc:  # noqa: BLE001 - the gap report must never fail or stop the export
        collector.disable(type(exc).__name__)


def _gap_report(collector, s3, bucket, run_prefix, started, time_left_s):
    """Write <run prefix>gap-report.json and one log line. NEVER raises: a failed comparison is a status in the document (when it can be
    written) and in the log, and the export it follows is already committed (manifest and latest.json are written)."""
    key = run_prefix + GAP_REPORT_KEY
    doc = {"report_version": 1, "export_started_at": started.isoformat(), "export_prefix": run_prefix, "key": key, "status": "failed",
           "limits": {"ids_per_class": gap_report.MAX_IDS}}
    seen, read_ok = None, False
    try:
        left = time_left_s() if time_left_s else None
        if collector.failed:
            doc.update(error=collector.failed)
        elif left is not None and left < GAP_REPORT_MIN_LEFT_S:
            doc.update(status="skipped", reason="no time left (%.0f s left, needs %.0f s)" % (left, GAP_REPORT_MIN_LEFT_S))
        else:
            budget = float(os.environ.get("BACKUP_READ_BUDGET_S", "780"))
            if left is not None:
                budget = max(30.0, min(budget, left - 90.0))
            reader = _open_gap_reader(budget)
            seen = gap_report.Collector(facts=True)   # streamed straight into digests: no full FalkorDB record is kept
            try:
                export_nodes(reader, seen.add_node, PAGE_SIZE, None)
                export_relationships(reader, seen.add_rel, PAGE_SIZE, None)
            finally:
                reader.close()
            read_ok = True
            doc.update(gap_report.compare(collector, seen, started))
    except Exception as exc:  # noqa: BLE001 - the export is committed; this must never fail it
        doc.update(status="failed", error="%s: %s" % (type(exc).__name__, str(exc)[:300]))
    try:
        doc["bytes"] = _put_json(s3, bucket, key, doc)["bytes"]
    except Exception as exc:  # noqa: BLE001
        if doc["status"] in ("ok", "differences"):
            doc["status"] = "failed"
        doc["error"] = "document not written: %s" % str(exc)[:200]
    logger.info(gap_report.log_line(doc) + (" error=%s" % doc["error"] if doc.get("error") else "")
                + (" reason=%s" % doc["reason"] if doc.get("reason") else ""))
    check = _tracker_check(seen if read_ok else None, s3, bucket, run_prefix, started)
    return {"status": doc["status"], "key": key, "totals": doc.get("totals"), "tracker_check": check}


def _dynamodb():
    return boto3.client("dynamodb", region_name=os.environ.get("AWS_REGION", "us-west-2"))


def _tracker_check(seen, s3, bucket, run_prefix, started):
    """ENC-TSK-V40-0C: the FalkorDB records just read against this environment's own tracker and documents tables; writes
    <run prefix>tracker-check.json and one log line. NEVER raises. Until the function's role may scan the two tables the status
    is not_permitted."""
    key = run_prefix + TRACKER_CHECK_KEY
    doc = {"report_version": 1, "export_started_at": started.isoformat(), "key": key, "status": "failed"}
    try:
        if seen is None:
            doc.update(status="skipped", reason="the FalkorDB graph was not read")
        else:
            env = _config()["env"]
            tables = (os.environ.get("TRACKER_TABLE") or "devops-project-tracker-%s" % env,
                      os.environ.get("DOCUMENTS_TABLE") or "documents-%s" % env)
            client = _dynamodb()
            tracker_rows, document_rows = (gap_report.scan_rows(client, t) for t in tables)
            doc.update(gap_report.tracker_compare(tracker_rows, document_rows, seen, started), tables=list(tables))
    except Exception as exc:  # noqa: BLE001 - the export is committed; this must never fail it
        code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if code in ("AccessDeniedException", "AccessDenied"):
            doc.update(status="not_permitted", reason="the function's role may not scan the table")
        else:
            doc.update(status="failed", error=type(exc).__name__)
    try:
        _put_json(s3, bucket, key, doc)
    except Exception as exc:  # noqa: BLE001
        doc.update(status="failed", error="document not written: %s" % type(exc).__name__)
    logger.info(gap_report.tracker_log_line(doc) + (" error=%s" % doc["error"] if doc.get("error") else "")
                + (" reason=%s" % doc["reason"] if doc.get("reason") else ""))
    return {"status": doc["status"], "key": key, "totals": doc.get("totals")}


def _open_gap_reader(budget_s):
    import graph_repo

    fn = (os.environ.get("GRAPH_DUAL_WRITE_FUNCTION") or os.environ.get("FALKORDB_FUNCTION_NAME") or "").strip()
    return graph_repo.FunctionReadRepository(fn, os.environ.get("GRAPH_DUAL_WRITE_GRAPH", "").strip(), read_timeout_s=25.0, budget_s=budget_s)


# ---------------------------------------------------------------------------
# Gamma-only additions to the Neo4j primary export (ENC-TSK-T87-1D). Both run only when the environment is gamma AND the engine is Neo4j; on any
# other environment, and on a FalkorDB export, neither statement is issued and neither file is written. Neither can stop the export.
#  (1) before the export: the ordinary lookup indexes the record lookups need (fixed list below), CREATE INDEX IF NOT EXISTS, a short wait for
#      ONLINE, one log line, and the before/after states under <prefix><env>/ensure-indexes/latest.json (read by the graph-plane ensure-indexes
#      command). The export's schema.json, collected afterwards, then shows them.
#  (2) after the export: keyword-reference.json in the run prefix (listed in manifest.files as keyword_reference): Neo4j's native fulltext top 20
#      for the 40 anchor records of the v5 canary set, with production's query text (tools/aura_capture.py: tokens of two or more characters,
#      title 3 / intent 2 / description 1, the same Cypher). Ids and scores only; the anchor itself is not removed.
# ---------------------------------------------------------------------------

NEO4J_LOOKUP_INDEXES = (("Task", "record_id"), ("Issue", "record_id"), ("Feature", "record_id"), ("Plan", "record_id"),
                        ("Lesson", "record_id"), ("Document", "record_id"), ("Project", "project_id"))
LOOKUP_INDEX_WAIT_S = 30
KEYWORD_INDEX = "governed_record_text_ft"
KEYWORD_TOP = 20
KEYWORD_ASKED = KEYWORD_TOP + 1          # the anchor takes one place itself: ask for 21 so 20 others remain; said in the document's "top"
KEYWORD_BUDGET_S = 45                    # the whole reference, in total; the rest is marked 'not read: time'
KEYWORD_CALL_TIMEOUT_S = 10              # one statement, by transaction timeout, in a plain session (no retry)
INDEX_CALL_TIMEOUT_S = 15
INDEX_STEP_BUDGET_S = 60
_now = time.monotonic                    # the clock of both budgets (tests replace it)
KEYWORD_FIELD_BOOSTS = (("title", 3), ("intent", 2), ("description", 1))
_LUCENE_SPECIAL = set('+-&|!(){}[]^"~*?:\\/')
KEYWORD_PROJECTS = {"ENC": "enceladus", "DVP": "devops", "INT": "intelligence", "HFY": "harrisonfamily", "MOD": "mod", "FLY": "travel",
                    "GLC": "glamcocks", "FIN": "finance", "JAP": "jobapps"}
KEYWORD_ANCHORS = (
    "MOD-TSK-122", "DVP-TSK-671", "INT-TSK-388", "ENC-TSK-Q15", "ENC-TSK-D32", "ENC-TSK-009", "ENC-TSK-546", "ENC-TSK-Q14-0A", "ENC-TSK-378",
    "ENC-TSK-A78", "ENC-TSK-L19", "INT-TSK-125", "HFY-TSK-216", "ENC-TSK-507", "INT-TSK-131", "ENC-TSK-P42", "ENC-TSK-S43", "DVP-TSK-626",
    "DVP-TSK-807", "HFY-TSK-398", "DVP-TSK-848", "ENC-TSK-R79", "ENC-TSK-307", "ENC-TSK-R22", "MOD-TSK-083", "DVP-TSK-482", "FLY-TSK-008",
    "GLC-TSK-131", "ENC-TSK-206", "ENC-TSK-N28", "GLC-TSK-106", "FIN-TSK-245", "ENC-TSK-441", "JAP-TSK-477", "DVP-TSK-086", "ENC-TSK-724",
    "DVP-TSK-A52", "FLY-TSK-060", "DVP-TSK-020", "DVP-TSK-631",
)
# ENC-TSK-T86 (V2 anchors on gamma): the anchors of the V2 proof ON GAMMA. The 40 production ids above exist on gamma only in part (17 of 40), so the floors of the vector and
# keyword parts (32 of 40) could never be reached there. This is the SAME derivation as the original set (DOC-C4F5107E1651), applied to the gamma tracker: tasks with status closed
# and a title over 15 characters, of the nine projects of KEYWORD_PROJECTS, sorted by record_id, shuffled with random.Random(1), the first 40. Read through the gamma connector
# (tracker.list per project, record_type task, status closed, page_size 100, all pages) on 2026-12-26 at about 06:38Z: 2271 candidates (closed tasks with a title over 15 characters; closed in all: enceladus 1494,
# devops 423, jobapps 163, mod 139, harrisonfamily 37, travel 14, intelligence 1, glamcocks 0, finance 0 closed). The embedding condition of the
# original was NOT checked at selection (the connector cannot read it): a record without a vector or text stays in and counts as not scored; none is swapped. Fixed before any score.
KEYWORD_ANCHORS_GAMMA = (
    "ENC-TSK-025", "DVP-TSK-345", "FLY-TSK-006", "ENC-TSK-A91", "DVP-TSK-042", "DVP-TSK-030", "ENC-TSK-H64", "ENC-TSK-137", "ENC-TSK-806",
    "ENC-TSK-126", "ENC-TSK-534", "DVP-TSK-321", "ENC-TSK-G23", "ENC-TSK-824", "ENC-TSK-E94", "MOD-TSK-209", "ENC-TSK-816", "ENC-TSK-144",
    "ENC-TSK-362", "ENC-TSK-B93", "ENC-TSK-F41", "ENC-TSK-263", "ENC-TSK-468", "ENC-TSK-425", "ENC-TSK-G20", "ENC-TSK-A36", "ENC-TSK-041",
    "JAP-TASK-296", "ENC-TSK-802", "MOD-TSK-097", "DVP-TSK-032", "ENC-TSK-140", "ENC-TSK-831", "ENC-TSK-C43", "ENC-TSK-C11", "ENC-TSK-E60",
    "ENC-TSK-009", "ENC-TSK-303", "JAP-TASK-328", "ENC-TSK-C39",
)
KEYWORD_NODE_STATEMENT = ("MATCH (n {record_id: $rid, project_id: $pid}) RETURN n.title AS title, n.intent AS intent, n.updated_at AS updated_at LIMIT 1")
KEYWORD_STATEMENT = ("CALL db.index.fulltext.queryNodes($index, $q) YIELD node, score WHERE node.project_id = $pid "
                     "RETURN node.record_id AS rid, score, node.updated_at AS updated_at ORDER BY score DESC LIMIT $limit")


def _gamma_neo4j_extras(cfg, fk):
    return cfg.get("env") == "gamma" and not fk


def _timed_query(text, seconds):
    """The statement with a transaction timeout, so one slow call cannot hold the export (the driver's Query object); plain text where the driver is absent."""
    try:
        from neo4j import Query
        return Query(text, timeout=seconds)
    except Exception:  # noqa: BLE001
        return text


def _lucene_query(text):
    """The production keyword query (tools/aura_capture.py lucene_query): tokens of two or more characters, boosted per field."""
    tokens = list(dict.fromkeys(t for t in text.lower().split() if len(t) >= 2))
    plain = " OR ".join("".join("\\" + c if c in _LUCENE_SPECIAL else c for c in t) for t in tokens)
    return " OR ".join("%s:(%s)^%s" % (field, plain, boost) for field, boost in KEYWORD_FIELD_BOOSTS) if plain else ""


def _index_name(label, prop):
    return "enc_%s_%s" % (label.lower(), prop)


def _covering(rows, label, prop):
    """The index row that serves a lookup of `label`.`prop`: a RANGE (or the older BTREE) index on exactly that one property."""
    for r in rows:
        if r.get("type") in ("RANGE", "BTREE") and list(r.get("labelsOrTypes") or []) == [label] and list(r.get("properties") or []) == [prop]:
            return r
    return None


def _show_indexes(session):
    result = session.run(_timed_query("SHOW INDEXES YIELD name, type, entityType, labelsOrTypes, properties, state", INDEX_CALL_TIMEOUT_S))
    return [{"name": r["name"], "type": r["type"], "entityType": r["entityType"], "labelsOrTypes": list(r["labelsOrTypes"] or []),
             "properties": list(r["properties"] or []), "state": r["state"]} for r in result]


def _ensure_lookup_indexes(driver, database, cfg, s3=None, now=None):
    """Create the missing lookup indexes (IF NOT EXISTS), wait briefly for ONLINE, log one line, write the state document. Never raises."""
    try:
        session_kwargs = {"database": database} if database else {}
        with driver.session(**session_kwargs) as session:
            before = _show_indexes(session)
            targets, created = [], []
            for label, prop in NEO4J_LOOKUP_INDEXES:
                row = _covering(before, label, prop)
                targets.append({"label": label, "property": prop, "name": row["name"] if row else _index_name(label, prop),
                                "before": ("exists:" + row["state"]) if row else "missing"})
            began = _now()
            for t in targets:
                if t["before"] == "missing":
                    if _now() - began > INDEX_STEP_BUDGET_S:
                        raise TimeoutError("index step budget of %d s used up" % INDEX_STEP_BUDGET_S)
                    # the names come from the fixed list above: the statement text carries no outside value
                    session.run(_timed_query("CREATE INDEX %s IF NOT EXISTS FOR (n:`%s`) ON (n.`%s`)" % (t["name"], t["label"], t["property"]), INDEX_CALL_TIMEOUT_S)).consume()
                    created.append(t["name"])
            if created:
                try:
                    session.run("CALL db.awaitIndexes(%d)" % LOOKUP_INDEX_WAIT_S).consume()
                except Exception as exc:  # noqa: BLE001 - the states read below are the evidence either way
                    logger.warning("[WARN] db.awaitIndexes did not return cleanly: %s", type(exc).__name__)
            after = _show_indexes(session)
        for t in targets:
            row = _covering(after, t["label"], t["property"])
            t["after"] = ("exists:" + row["state"]) if row else "missing"
            t["created"] = t["name"] in created
        at = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
        all_online = all(t["after"] == "exists:ONLINE" for t in targets)
        document = {"mode": "ensure_indexes", "engine": "neo4j", "env": cfg["env"], "apply": True, "at": at, "targets": targets,
                    "created": created, "all_online": all_online, "index_count_before": len(before), "index_count_after": len(after)}
        _put_json(s3 or _get_s3(), cfg["bucket"], "%s%s/ensure-indexes/latest.json" % (cfg["prefix"], cfg["env"]), document)
        logger.info("[ENSURE-INDEXES] %s", ", ".join("%s=%s" % (t["name"], t["after"]) for t in targets))
        return document
    except Exception as exc:  # noqa: BLE001 - a failure here must never stop the export
        logger.warning("[WARN] ensure lookup indexes failed: %s: %s", type(exc).__name__, str(exc)[:200])
        return None


def _keyword_reference(driver, database, run_ts, now=None):
    """Neo4j's native fulltext top 20 (asked as 21, the anchor taking one place) for each anchor, with production's query text. Plain reads in one
    session with a transaction timeout and no retry; the whole reference has KEYWORD_BUDGET_S, anchors not reached are marked 'not read: time'.
    A failed anchor is recorded in its own entry."""
    session_kwargs = {"database": database} if database else {}
    anchors = {}
    began = _now()
    with driver.session(**session_kwargs) as session:
        def read(text, params):
            return [dict(rec) for rec in session.run(_timed_query(text, KEYWORD_CALL_TIMEOUT_S), **params)]

        for rid in KEYWORD_ANCHORS_GAMMA:
            pid = KEYWORD_PROJECTS.get(rid.split("-", 1)[0], "")
            entry = {"query": None, "text": None, "project_id": pid, "updated_at": None, "results": []}
            if _now() - began > KEYWORD_BUDGET_S:
                entry["error"] = "not read: time"
                anchors[rid] = entry
                continue
            try:
                rows = read(KEYWORD_NODE_STATEMENT, {"rid": rid, "pid": pid})
                if not rows:
                    entry["error"] = "anchor not found"
                else:
                    title, intent = rows[0].get("title") or "", rows[0].get("intent")
                    entry["updated_at"] = None if rows[0].get("updated_at") is None else str(rows[0]["updated_at"])
                    text = " ".join(("%s %s" % (title, intent if isinstance(intent, str) else "")).split())[:300].strip()
                    entry["text"] = text      # the plain title plus intent, cut to 300 characters, exactly what goes into _lucene_query
                    entry["query"] = _lucene_query(text)
                    hits = read(KEYWORD_STATEMENT, {"index": KEYWORD_INDEX, "q": entry["query"], "pid": pid, "limit": KEYWORD_ASKED})
                    best, stamp = {}, {}
                    for h in hits:
                        if h.get("rid") and h["score"] > best.get(h["rid"], float("-inf")):
                            best[h["rid"]] = h["score"]
                            stamp[h["rid"]] = None if h.get("updated_at") is None else str(h["updated_at"])
                    ordered = sorted(best.items(), key=lambda kv: (-kv[1], kv[0]))[:KEYWORD_ASKED]
                    entry["results"] = [{"record_id": r, "score": sc, "updated_at": stamp[r]} for r, sc in ordered]
            except Exception as exc:  # noqa: BLE001
                entry["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:200])
            anchors[rid] = entry
    return {"export_run_ts": run_ts, "as_of": (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ"), "index": KEYWORD_INDEX,
            "top": KEYWORD_ASKED, "anchors": anchors}


# ---------------------------------------------------------------------------
# Vector reference (ENC-TSK-T87-1H, for ENC-TSK-T87-0Q criterion 3): Neo4j's OWN vector index top 25 for a fixed sample, written beside the export as
# vector-reference.json and listed in manifest.files as vector_reference. Same guards as the keyword reference (gamma, Neo4j primary export only; a
# failure is logged and never stops the export). The sample is a simple rule the plane and the seam can repeat, and the queried ids are stored in the
# file, so a reader takes the ids from the file and never has to repeat the rule: the first VECTOR_REF_POOL record ids, ordered by sha1 of the id, of the live
# nodes (no superseded_by) of VECTOR_REF_LABEL in VECTOR_REF_PROJECT that have an embedding: the pool vector_top_k draws its full, partial and none classes
# from. Per node: the index is asked for VECTOR_REF_ASKED (145) candidates, the filters of the reader are applied (other node, same project, not superseded),
# and the nearest VECTOR_REF_K (25) are kept, as record_id, score and updated_at: the shape vector_top_k asks the FalkorDB index. Never a vector. A transaction timeout per query, a total budget, no retry.
# ---------------------------------------------------------------------------

VECTOR_REF_LABEL = "Task"
VECTOR_REF_PROJECT = "enceladus"
VECTOR_REF_POOL = 150
VECTOR_REF_ASKED = 145     # candidates asked of the index (VECTOR_TOPK_FETCH of the plane: the function engine's shape), filtered afterwards
VECTOR_REF_K = 25          # kept after the filters: the nearest 25 others
VECTOR_REF_BUDGET_S = 60
VECTOR_REF_CALL_TIMEOUT_S = 5
VECTOR_REF_IDS_STATEMENT = ("MATCH (n:`%s`) WHERE n.project_id = $pid AND n.superseded_by IS NULL AND n.embedding IS NOT NULL RETURN n.record_id AS rid" % VECTOR_REF_LABEL)
VECTOR_REF_INDEX_STATEMENT = ("SHOW VECTOR INDEXES YIELD name, labelsOrTypes, properties, options WHERE labelsOrTypes = ['%s'] AND properties = ['embedding'] "
                              "RETURN name, options" % VECTOR_REF_LABEL)
VECTOR_REF_QUERY_STATEMENT = ("MATCH (n:`%s` {record_id: $rid, project_id: $pid}) CALL db.index.vector.queryNodes($index, $asked, n.embedding) YIELD node AS m, score "
                              "WHERE m.record_id <> n.record_id AND m.project_id = $pid AND m.superseded_by IS NULL "
                              "RETURN m.record_id AS rid, score, m.updated_at AS updated_at ORDER BY score DESC LIMIT $k" % VECTOR_REF_LABEL)


def _vector_ref_pool(ids):
    """The fixed sample: the first VECTOR_REF_POOL distinct ids ordered by the sha1 of the id."""
    return sorted({str(i) for i in ids if i}, key=lambda r: hashlib.sha1(r.encode()).hexdigest())[:VECTOR_REF_POOL]


def _vector_reference(driver, database, run_ts, now=None):
    session_kwargs = {"database": database} if database else {}
    began = _now()
    nodes = {}
    with driver.session(**session_kwargs) as session:
        def read(text, **params):
            return [dict(rec) for rec in session.run(_timed_query(text, VECTOR_REF_CALL_TIMEOUT_S), **params)]

        idx = read(VECTOR_REF_INDEX_STATEMENT)
        if not idx:
            raise RuntimeError("no vector index on %s.embedding" % VECTOR_REF_LABEL)
        index_name, options = idx[0]["name"], idx[0].get("options")
        pool = _vector_ref_pool(r["rid"] for r in read(VECTOR_REF_IDS_STATEMENT, pid=VECTOR_REF_PROJECT))
        for rid in pool:
            entry = {"results": []}
            if _now() - began > VECTOR_REF_BUDGET_S:
                entry["error"] = "not read: time"
            else:
                try:
                    hits = read(VECTOR_REF_QUERY_STATEMENT, rid=rid, pid=VECTOR_REF_PROJECT, index=index_name, asked=VECTOR_REF_ASKED, k=VECTOR_REF_K)
                    entry["results"] = [{"record_id": h["rid"], "score": float(h["score"]),
                                         "updated_at": None if h.get("updated_at") is None else str(h["updated_at"])} for h in hits]
                except Exception as exc:  # noqa: BLE001
                    entry["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:200])
            nodes[rid] = entry
    return {"export_run_ts": run_ts, "as_of": (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ"), "label": VECTOR_REF_LABEL,
            "project_id": VECTOR_REF_PROJECT, "index": index_name, "index_options": options, "asked": VECTOR_REF_ASKED, "kept": VECTOR_REF_K, "k": VECTOR_REF_K, "pool": VECTOR_REF_POOL,
            "sample_rule": "the first %d record ids ordered by sha1 of the id among the live %s nodes of project %s that have an embedding" % (VECTOR_REF_POOL, VECTOR_REF_LABEL, VECTOR_REF_PROJECT),
            "queried_ids": list(nodes), "nodes": nodes}


def _export_data(driver, s3, bucket, run_prefix, database, stage, fk, gap=None):
    """The node and relationship files of one attempt. With the engine at neo4j this is the code that always ran, in the same order and
    with the same stage names; with FalkorDB it also reads the counts before and after and returns the consistency verdict."""
    files = {}
    seen_nodes = seen_rels = eid_key = rel_check = None
    counts_before = None
    if fk:  # ENC-TSK-T85-0J: rows move under writes, so the counts are read before and after and the distinct ids are counted
        seen_nodes, seen_rels, eid_key, rel_check = set(), set(), {}, {}
        counts_before = _graph_counts(driver)

    stage.set("export_nodes")
    nodes_spool = GzipNdjsonSpool()
    try:
        node_sink = nodes_spool.write_record
        if gap is not None:  # ENC-TSK-T87-0H criterion 4: the gap report keeps each record's id and digest while the export streams
            node_sink = lambda rec: (nodes_spool.write_record(rec), _collect(gap, gap.add_node, rec))  # noqa: E731
        node_count, per_label = export_nodes(driver, node_sink, PAGE_SIZE, database, seen=seen_nodes, eid_key=eid_key)
        logger.info("[INFO] streamed %d nodes", node_count)
        stage.set("upload_nodes")
        files["nodes"] = _upload_spool(s3, nodes_spool, bucket, run_prefix + "nodes.ndjson.gz")
    finally:
        nodes_spool.close()

    stage.set("export_relationships")
    rels_spool = GzipNdjsonSpool()
    try:
        rel_sink = rels_spool.write_record
        if gap is not None:
            rel_sink = lambda rec: (rels_spool.write_record(rec), _collect(gap, gap.add_rel, rec))  # noqa: E731
        rel_count, per_type = export_relationships(
            driver, rel_sink, PAGE_SIZE, database, seen=seen_rels, eid_key=eid_key, rel_check=rel_check
        )
        logger.info("[INFO] streamed %d relationships", rel_count)
        stage.set("upload_relationships")
        files["relationships"] = _upload_spool(
            s3, rels_spool, bucket, run_prefix + "relationships.ndjson.gz"
        )
    finally:
        rels_spool.close()

    consistency = None
    if fk:
        stage.set("consistency")
        consistency = _consistency(counts_before, _graph_counts(driver), len(seen_nodes), len(seen_rels), node_count, rel_count, rel_check)
    return {"files": files, "node_count": node_count, "per_label": per_label, "rel_count": rel_count, "per_type": per_type,
            "consistency": consistency}


def _replay_check(client=None):
    """ENC-TSK-V41-0G: second-engine writes still waiting for replay (queue) or given up on (dead-letter queue). None without a queue."""
    urls = [os.environ.get(k, "").strip() for k in ("GRAPH_REPLAY_QUEUE_URL", "GRAPH_REPLAY_DLQ_URL")]
    if not all(urls):
        return None
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    try:
        client = client or boto3.client("sqs", region_name=os.environ.get("AWS_REGION", "us-west-2"))
        queued, dead = (sum(int(client.get_queue_attributes(QueueUrl=u, AttributeNames=names)["Attributes"].get(n, 0)) for n in names)
                        for u in urls)
        result = {"status": "unreplayed" if queued or dead else "ok", "queued": queued, "dead": dead}
    except Exception as exc:  # noqa: BLE001 - a failed count never fails the backup
        result = {"status": "could_not_run", "error": type(exc).__name__}
    log = logger.info if result["status"] == "ok" else logger.error
    log("[REPLAY-CHECK] %s", " ".join("%s=%s" % kv for kv in result.items()))
    return result


def _run_export(driver, cfg, creds, database, stage, time_left_s=None, emit_metric=True):
    s3 = _get_s3()
    started = datetime.now(timezone.utc)
    t0 = time.monotonic()
    run_ts = started.strftime("%Y%m%dT%H%M%SZ")
    fk = _is_falkordb(driver)
    sub = FALKORDB_SUBDIR if fk else ""  # "" for Neo4j: every key below is then exactly what it always was
    run_prefix = "%s%s/%s%s/%s/" % (cfg["prefix"], cfg["env"], sub, started.strftime("%Y/%m/%d"), run_ts)
    bucket = cfg["bucket"]
    attempts = []
    time_limit_s = time_left_s() if (fk and time_left_s) else None  # what the invocation had when the export began
    gap = gap_report.Collector() if (emit_metric and _gap_report_wanted(fk, cfg)) else None  # ENC-TSK-T87-0H criterion 4
    if _gamma_neo4j_extras(cfg, fk):
        stage.set("ensure_indexes")
        _ensure_lookup_indexes(driver, database, cfg, s3)
    while True:
        t_attempt = time.monotonic()
        data = _export_data(driver, s3, bucket, run_prefix, database, stage, fk, gap)
        if not fk:
            break
        c = data["consistency"]
        attempts.append({"attempt": len(attempts) + 1, "ok": c["ok"], "seconds": round(time.monotonic() - t_attempt, 1),
                         "nodes_gap": c["nodes"]["gap_outside_range"], "relationships_gap": c["relationships"]["gap_outside_range"],
                         "key_mismatch": c["relationships"]["key_mismatch"], "dangling": c["relationships"]["dangling"],
                         "spool_bytes": sum(f["bytes"] for f in data["files"].values())})
        if c["ok"]:
            break
        # one relationship deleted and recreated during the export is normal traffic: read everything once more, if the time allows
        left = time_left_s() if time_left_s else None
        took = time.monotonic() - t_attempt
        if len(attempts) >= EXPORT_ATTEMPTS or (left is not None and left < 1.5 * took + 60):
            raise BackupError("consistency", "rows moved under writes by more than the counts changed (attempts: %s): %s"
                              % (json.dumps(attempts), json.dumps(c)))
        logger.warning("[WARN] consistency failed on attempt %d (%s); exporting again", len(attempts), json.dumps(attempts[-1]))
    files = data["files"]
    node_count, per_label, rel_count, per_type = data["node_count"], data["per_label"], data["rel_count"], data["per_type"]
    consistency = data["consistency"]
    if fk:
        consistency = dict(consistency, attempt=len(attempts), attempts=attempts)

    stage.set("schema")
    schema = collect_schema(driver, database)
    schema_doc = dict(schema, export_version=EXPORT_VERSION, env=cfg["env"])
    stage.set("upload_schema")
    files["schema"] = _put_json(s3, bucket, run_prefix + "schema.json", schema_doc)
    if _gamma_neo4j_extras(cfg, fk):
        try:
            stage.set("keyword_reference")
            files["keyword_reference"] = _put_json(s3, bucket, run_prefix + "keyword-reference.json", _keyword_reference(driver, database, run_ts))
        except Exception as exc:  # noqa: BLE001 - never stops the export; the manifest then lists no such file
            logger.warning("[WARN] keyword reference not written: %s: %s", type(exc).__name__, str(exc)[:200])
        try:
            stage.set("vector_reference")
            files["vector_reference"] = _put_json(s3, bucket, run_prefix + "vector-reference.json", _vector_reference(driver, database, run_ts))
        except Exception as exc:  # noqa: BLE001 - never stops the export; the manifest then lists no such file
            logger.warning("[WARN] vector reference not written: %s: %s", type(exc).__name__, str(exc)[:200])

    stage.set("manifest")
    finished = datetime.now(timezone.utc)
    duration_s = round(time.monotonic() - t0, 3)
    uri = urlparse(str(creds.get("NEO4J_URI", "")))
    manifest = {
        "export_version": EXPORT_VERSION,
        "env": cfg["env"],
        "started_at": started.isoformat(),
        "finished_at": finished.isoformat(),
        "duration_s": duration_s,
        "node_count": node_count,
        "rel_count": rel_count,
        "per_label_counts": per_label,
        "per_type_counts": per_type,
        "files": files,
        "source": {
            "database": database or creds.get("NEO4J_DATABASE") or "neo4j",
            "host": uri.hostname,
            "scheme": uri.scheme,
            "server_version": schema["server"]["version"],
        } if not fk else {
            "engine": "falkordb",
            "function": driver._fn,
            "graph": driver._graph,
        },
        "page_size": PAGE_SIZE if not fk else {"nodes": FALKORDB_NODE_PAGE, "relationships": FALKORDB_REL_PAGE},
        "stable_key_order": list(STABLE_KEY_PROPS),
        "bucket": bucket,
        "prefix": run_prefix,
    }
    if fk:
        manifest["consistency"] = consistency
        manifest["resources"] = _resources(duration_s, time_limit_s, max([a["spool_bytes"] for a in attempts] or [0]), len(attempts))
        logger.info("[INFO] resources: %s", json.dumps(manifest["resources"]))
    manifest_key = run_prefix + "manifest.json"
    # The manifest is the commit marker: nothing else may be written after it
    # except the latest.json pointer.
    manifest_info = _put_json(s3, bucket, manifest_key, manifest)

    stage.set("latest_pointer")
    latest_key = "%s%s/%slatest.json" % (cfg["prefix"], cfg["env"], sub)
    _put_json(
        s3,
        bucket,
        latest_key,
        {
            "export_version": EXPORT_VERSION,
            "env": cfg["env"],
            "manifest_key": manifest_key,
            "manifest_sha256": manifest_info["sha256"],
            "run_ts": run_ts,
            "finished_at": finished.isoformat(),
            "node_count": node_count,
            "rel_count": rel_count,
        },
    )

    stage.set("metrics")
    total_bytes = sum(f["bytes"] for f in files.values()) + manifest_info["bytes"]
    if emit_metric:  # only the stage's own primary nightly (an event without source_engine) reports freshness; the second engine's never does
        _emit_metrics(cfg["env"], total_bytes, node_count, rel_count)

    logger.info(
        "[SUCCESS] snapshot s3://%s/%s (%d nodes, %d rels, %d bytes, %.1fs)",
        bucket, run_prefix, node_count, rel_count, total_bytes, duration_s,
    )
    gap_result = _gap_report(gap, s3, bucket, run_prefix, started, time_left_s) if gap is not None else None
    replay_result = _replay_check() if emit_metric else None  # ENC-TSK-V41-0G: once a night, with the primary's run
    return {
        **({"gap_report": gap_result} if gap_result is not None else {}),
        **({"replay_check": replay_result} if replay_result is not None else {}),
        "statusCode": 200,
        "ok": True,
        "env": cfg["env"],
        "s3_bucket": bucket,
        "manifest_key": manifest_key,
        "latest_key": latest_key,
        "node_count": node_count,
        "rel_count": rel_count,
        "bytes": total_bytes,
        "duration_s": duration_s,
        **({"engine": "falkordb", "consistency": consistency, "resources": manifest["resources"]} if fk else {}),
    }


# ---------------------------------------------------------------------------
# Read comparison mode (ENC-TSK-T87-0H). A separate mode of this function: an event {"mode": "read_compare", "event_time": <UTC time of the
# schedule firing>, "statements": [ids]} runs listed read statements, by id, on Neo4j in read transactions and writes the digest document under
# the backup prefix, plus read-compare/latest.json that names it. The run id is derived from the event time, so each firing has its own
# document and a repeated firing of the same time writes the same one. The scheduled event is the only way in: the graph-plane ops job reads
# the document and latest.json from S3 and holds no right to invoke this function. The statement text comes only from the shipped list
# read_statements.json, never from the event. Gamma only: it refuses on any other environment before it
# opens a connection. An event without "mode" never reaches this code, so the nightly export is as before.
# ---------------------------------------------------------------------------

READ_COMPARE_MODE = "read_compare"


class ReadCompareRefused(RuntimeError):
    """The read comparison mode refuses: not gamma, or an event that is not exactly what the mode accepts."""


def _read_compare_check(event, cfg):
    if cfg["env"] != "gamma":
        raise ReadCompareRefused("read_compare runs on gamma only (this function is %s)" % cfg["env"])
    if event.get("source_engine"):
        raise ReadCompareRefused("read_compare reads Neo4j only; source_engine must not be set")
    extra = set(event) - {"mode", "event_time", "statements"}
    if extra:
        raise ReadCompareRefused("unknown event keys: %s" % ", ".join(sorted(extra)))
    event_time = str(event.get("event_time", ""))
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", event_time):
        raise ReadCompareRefused("event_time must be the UTC time of the schedule firing, like 2026-12-25T04:20:00Z")
    return hashlib.sha256(event_time.encode()).hexdigest()[:32]


def _load_read_statements():
    import read_compare_canon as canon  # shipped beside this file; one canonical form for both engines

    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "read_statements.json")) as fh:
        listed = {s["id"]: s for s in json.load(fh)["statements"]}
    return canon, listed


def _log_read_compare(kind, run_id=None, event_time=None, result=None):
    """The read_compare mode's own start and success lines (ENC-TSK-T87-0L): run id, event time, and on success the two keys written and the
    statement count; no row content. A failure to build or write a line never fails the invocation."""
    try:
        if kind == "start":
            logger.info("[READ-COMPARE] start run_id=%s event_time=%s", run_id, event_time)
        else:
            logger.info("[READ-COMPARE] success run_id=%s event_time=%s digest_key=%s latest_key=%s statements=%s",
                        run_id, event_time, (result or {}).get("key"), (result or {}).get("latest_key"), len((result or {}).get("statements") or []))
    except Exception:  # noqa: BLE001 - a log line must never fail the backup function
        pass


def _read_compare(driver, database, cfg, event, run_id, s3=None):
    canon, listed = _load_read_statements()
    wanted = event.get("statements")
    if wanted is None:
        wanted = sorted(i for i, s in listed.items() if s["class"] in ("RUN", "DIALECT", "HELPER"))
    if not isinstance(wanted, list) or not wanted or any(i not in listed or listed[i]["class"] not in ("RUN", "DIALECT", "HELPER") for i in wanted):
        raise ReadCompareRefused("statements must name ids of RUN, DIALECT or HELPER statements of the shipped list")
    session_kwargs = {"database": database} if database else {}
    started = time.time()
    docs = {}
    with driver.session(**session_kwargs) as session:
        def execute(text, params):
            def _tx(tx):
                result = tx.run(text, **params)
                return list(result.keys()), [dict(rec) for rec in result]
            return session.execute_read(_tx)

        titles = {}
        if any(set(listed[i]["params"]) & {"search_query", "tokens"} for i in wanted):
            for anchor in canon.ANCHORS:
                cols, rows = execute(listed[canon.TITLE_STATEMENT]["statement"], {"project_id": canon.PROJECT_ID, "rid": anchor})
                if rows:
                    titles[anchor] = rows[0].get("title")
        for i in wanted:
            t0 = time.time()
            docs[i] = canon.run_statement(listed[i], execute, titles, paging=canon.paging_for("neo4j", canon.rule_of(listed[i])))
            docs[i]["ms"] = int((time.time() - t0) * 1000)
    document = {"mode": READ_COMPARE_MODE, "engine": "neo4j", "run_id": run_id, "event_time": event["event_time"], "env": cfg["env"], "statements": docs}
    key = "%s%s/read-compare/%s/neo4j.json" % (cfg["prefix"], cfg["env"], run_id)
    s3 = s3 or _get_s3()
    written = _put_json(s3, cfg["bucket"], key, document)
    # the pointer is written last: a reader that finds it finds a complete document
    latest_key = "%s%s/read-compare/latest.json" % (cfg["prefix"], cfg["env"])
    _put_json(s3, cfg["bucket"], latest_key,
              {"run_id": run_id, "event_time": event["event_time"], "key": key, "bytes": written["bytes"], "sha256": written["sha256"], "env": cfg["env"]})
    return {"mode": READ_COMPARE_MODE, "run_id": run_id, "env": cfg["env"], "bucket": cfg["bucket"], "key": key, "latest_key": latest_key, "bytes": written["bytes"],
            "sha256": written["sha256"], "ms": int((time.time() - started) * 1000),
            "statements": [dict(canon.summary(docs[i]), ms=docs[i]["ms"]) for i in wanted]}


def lambda_handler(event, context):
    """Export the Neo4j graph to S3 (or, with ``{"dry_run": true}``, probe it)."""
    event = event if isinstance(event, dict) else {}
    dry_run = bool(event.get("dry_run"))
    stage = _Stage()
    logger.info("[START] Neo4j graph snapshot export (dry_run=%s)", dry_run)

    driver = None
    try:
        stage.set("config")
        cfg = _config()
        read_compare_run = _read_compare_check(event, cfg) if event.get("mode") == READ_COMPARE_MODE else None

        # the read comparison reads Neo4j and nothing else: at stage falkordb (no source_engine in the event) the stage default would be the FalkorDB reader
        engine = "neo4j" if read_compare_run else _source_engine(event)
        if engine == "falkordb":  # ENC-TSK-T85-0J: no Neo4j credentials; the plane's graph function is the source
            creds, database = {}, None
            stage.set("connect")
            driver = _open_falkordb_reader()
            driver.verify_connectivity()
            logger.info("[INFO] FalkorDB graph function verified")
        else:
            stage.set("credentials")
            creds = _get_neo4j_credentials()
            database = creds.get("NEO4J_DATABASE") or None

            stage.set("connect")
            driver = _open_driver(creds)
            driver.verify_connectivity()
            logger.info("[INFO] Neo4j connection verified")

        if read_compare_run:
            stage.set("read_compare")
            _log_read_compare("start", run_id=read_compare_run, event_time=event.get("event_time"))
            result = _read_compare(driver, database, cfg, event, read_compare_run)
            _log_read_compare("success", run_id=read_compare_run, event_time=event.get("event_time"), result=result)
            return result
        if dry_run:
            return _dry_run(driver, database, stage)
        left = (lambda: context.get_remaining_time_in_millis() / 1000.0) if hasattr(context, "get_remaining_time_in_millis") else None
        # The freshness metric (one name, one dimension, the existing alarm) is sent by the nightly of the stage's own primary engine ALONE:
        # an invocation that names source_engine (the second nightly rule, a proof run) never sends it, at any stage and for either engine.
        emit_metric = not (isinstance(event, dict) and event.get("source_engine"))
        return _run_export(driver, cfg, creds, database, stage, left, emit_metric)
    except Exception as exc:
        logger.exception(
            "[ERROR] stage=%s %s: %s", stage.name, type(exc).__name__, exc
        )
        raise BackupError(stage.name, "%s: %s" % (type(exc).__name__, exc)) from exc
    finally:
        if driver is not None:
            try:
                driver.close()
            except Exception:  # pragma: no cover - close must never mask the result
                logger.warning("[WARN] driver.close() failed", exc_info=True)
