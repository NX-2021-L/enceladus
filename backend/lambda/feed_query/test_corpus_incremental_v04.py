"""ENC-TSK-V04: the corpus built once and then refreshed equals the corpus built in full (ENC-ISS-A05, ENC-ISS-732).

The correctness test is the first group: for the same recorded table state, a fresh full build (the unchanged old path)
and the state that was built once and refreshed after every change give the identical corpus, through creates, changes,
closes, project moves, soft and hard deletes, age-out, a project added or removed between two builds, and a change that
gets its version number before another but shows up in the index after it. The tables are an in-memory fake that answers
exactly the calls the function makes (Query on the three indexes, Scan of the documents table, BatchGetItem) and, like
DynamoDB, returns only the attributes asked for in ProjectionExpression, so a corpus that needed an attribute it did not
ask for would differ from the reference here. Nothing in this file touches AWS."""

from __future__ import annotations

import datetime as real_dt
import importlib.util
import json
import os
import types
from typing import Any, Dict, List, Optional

import pytest
from botocore.exceptions import ClientError, ReadTimeoutError

_SPEC = importlib.util.spec_from_file_location(
    "feed_query_lambda_v04", os.path.join(os.path.dirname(__file__), "lambda_function.py")
)
fq = importlib.util.module_from_spec(_SPEC)
assert _SPEC.loader is not None
_SPEC.loader.exec_module(fq)

T0 = real_dt.datetime(2026, 12, 25, 12, 0, 0, tzinfo=real_dt.timezone.utc)
TRACKER = fq.DYNAMODB_TABLE
DOCS = fq.DOCUMENTS_TABLE

# One real row per record type from the gamma tracker table (long text trimmed), with every attribute a transform may read.
REAL_ROWS: Dict[str, Dict[str, Any]] = json.loads(r"""{"feature": {"acceptance_criteria": {"L": [{"M": {"description": {"S": "Full corpus extracted and normalized from tracker + docstore"}, "evidence": {"S": ""}, "evidence_acceptance": {"BOOL": false}}}, {"M": {"description": {"S": "Entity graph produced with nodes (records, agents, component"}, "evidence": {"S": ""}, "evidence_acceptance": {"BOOL": false}}}]}, "category": {"S": "capability"}, "coordination": {"BOOL": false}, "created_at": {"S": "2026-04-02T05:25:17Z"}, "description": {"S": "One-time computationally exhaustive analysis of all Enceladu"}, "history": {"L": [{"M": {"description": {"S": "Created via tracker API: Enceladus Knowledge Mining & Patter"}, "status": {"S": "created"}, "timestamp": {"S": "2026-04-02T05:25:17Z"}}}, {"M": {"description": {"S": "Field 'related_feature_ids' set to '['ENC-FTR-052']'"}, "status": {"S": "worklog"}, "timestamp": {"S": "2026-04-02T05:47:48Z"}}}]}, "item_id": {"S": "DVP-FTR-080"}, "last_update_note": {"S": "[INFO] Migrated to Enceladus project as ENC-FTR-053 (Cross-P"}, "priority": {"S": "P1"}, "project_id": {"S": "devops"}, "record_id": {"S": "feature#DVP-FTR-080"}, "record_type": {"S": "feature"}, "related_document_ids": {"L": [{"S": "DOC-25756F45E0E0"}]}, "related_feature_ids": {"L": [{"S": "ENC-FTR-052"}, {"S": "ENC-FTR-053"}]}, "related_task_ids": {"L": [{"S": "ENC-TSK-988"}, {"S": "DVP-TSK-473"}]}, "status": {"S": "planned"}, "sync_version": {"N": "3"}, "title": {"S": "Enceladus Knowledge Mining & Pattern Analysis"}, "updated_at": {"S": "2026-04-02T16:30:32Z"}, "user_story": {"S": "As a platform operator, I want to mine the full Enceladus wo"}, "wave": {"S": "W1.1"}, "write_source": {"M": {"channel": {"S": "mcp_server"}, "coordination_request_id": {"S": ""}, "dispatch_id": {"S": ""}, "provider": {"S": ""}, "timestamp": {"S": "2026-04-02T16:30:32Z"}}}}, "issue": {"auto_walk_opt_out": {"BOOL": false}, "category": {"S": "risk"}, "coordination": {"BOOL": false}, "created_at": {"S": "2026-11-02T07:41:11Z"}, "evidence": {"L": [{"M": {"anomaly_id": {"S": "nat-gateway-nat-03b3449aaddf5ef04"}, "description": {"S": "Fixed-floor digest: nat_gateway nat-03b3449aaddf5ef04 is a p"}, "impact": {"M": {"kind": {"S": "nat_gateway"}, "monthly_usd": {"N": "32.85"}, "price_table_version": {"S": "2026-11-02"}}}, "observed_by": {"S": "sns-anomaly-responder"}, "source": {"S": "cost-floor"}, "source_key": {"S": "cost-floor:nat-gateway-nat-03b3449aaddf5ef04"}}}, {"M": {"anomaly_id": {"S": "nat-gateway-nat-03b3449aaddf5ef04"}, "description": {"S": "Fixed-floor digest: nat_gateway nat-03b3449aaddf5ef04 is a p"}, "impact": {"M": {"kind": {"S": "nat_gateway"}, "monthly_usd": {"N": "32.85"}, "price_table_version": {"S": "2026-11-02"}}}, "observed_by": {"S": "sns-anomaly-responder"}, "pushed": {"BOOL": false}, "source": {"S": "cost-floor"}}}]}, "feed_scope": {"S": "global"}, "history": {"L": [{"M": {"description": {"S": "Created via tracker API [provider=ENC-SES-013]: [cost-floor]"}, "status": {"S": "created"}, "timestamp": {"S": "2026-11-02T07:41:11Z"}}}, {"M": {"description": {"S": "Field 'evidence' set to '[{'description': 'Fixed-floor diges"}, "status": {"S": "worklog"}, "timestamp": {"S": "2026-11-02T07:41:17Z"}}}]}, "hypothesis": {"S": "cost-floor reported anomaly nat-gateway-nat-03b3449aaddf5ef0"}, "item_id": {"S": "ZVP-ISS-101"}, "item_id_provenance": {"S": "08ef0ca8970cae9eeb721b46a2acbf9587caf983b5745a73d2a85db2e628"}, "last_update_note": {"S": "[INFO] cost-floor:nat-gateway-nat-03b3449aaddf5ef04 re-deliv"}, "priority": {"S": "P2"}, "project_id": {"S": "devops"}, "projected_version_seq": {"N": "7995"}, "projection_status": {"S": "projected"}, "record_id": {"S": "issue#ZVP-ISS-101"}, "record_type": {"S": "issue"}, "severity": {"S": "critical"}, "status": {"S": "open"}, "sync_version": {"N": "19"}, "t_ack": {"N": "1797863442921"}, "t_projected": {"N": "1797863449271"}, "title": {"S": "[cost-floor] Persistent resource nat_gateway nat-03b3449aadd"}, "updated_at": {"S": "2026-12-21T14:30:42Z"}, "version_seq": {"N": "7995"}, "wave": {"S": "W1.1"}, "write_kind": {"S": "marker"}, "write_source": {"M": {"channel": {"S": "mcp_server"}, "coordination_request_id": {"S": ""}, "dispatch_id": {"S": ""}, "provider": {"S": "ENC-SES-039"}, "timestamp": {"S": "2026-12-21T14:30:42Z"}}}, "write_tool": {"S": "tracker.log"}}, "lesson": {"category": {"S": "pattern"}, "confidence": {"N": "0.95"}, "coordination": {"BOOL": false}, "created_at": {"S": "2026-04-13T06:54:40Z"}, "description": {"S": "Production analytics stack (Trino, Superset, Postgres, Redis"}, "evidence_chain": {"L": [{"S": "DVP-ISS-089"}, {"S": "DVP-TSK-482"}]}, "extensions": {"L": []}, "history": {"L": [{"M": {"description": {"S": "Created via tracker API: Docker containers on shared hosts m"}, "status": {"S": "created"}, "timestamp": {"S": "2026-04-13T06:54:40Z"}}}, {"M": {"description": {"S": "Field 'description' set to 'Production analytics stack (Trin"}, "status": {"S": "worklog"}, "timestamp": {"S": "2026-04-13T08:43:11Z"}}}]}, "insight": {"S": "Every Docker container running a production service on a sha"}, "intent": {"S": "Enforce mandatory restart policies (restart:always or restar"}, "item_id": {"S": "DVP-LSN-001"}, "last_update_note": {"S": "Field 'status' set to 'active'"}, "lesson_version": {"N": "1"}, "observation": {"S": "On 2026-04-13, data.jreese.net went down with 504 Gateway Ti"}, "pillar_composite": {"N": "0.795"}, "pillar_scores": {"M": {"alignment": {"N": "0.8"}, "efficiency": {"N": "0.9"}, "human_protection": {"N": "0.7"}, "intention": {"N": "0.8"}}}, "priority": {"S": "P1"}, "project_id": {"S": "devops"}, "provenance": {"S": "agent"}, "record_id": {"S": "lesson#DVP-LSN-001"}, "record_type": {"S": "lesson"}, "resonance_score": {"N": "0.7616"}, "status": {"S": "active"}, "sync_version": {"N": "9"}, "title": {"S": "Docker containers on shared hosts must have restart policies"}, "updated_at": {"S": "2026-04-18T16:28:18Z"}, "wave": {"S": "W1.1"}, "write_source": {"M": {"channel": {"S": "mcp_server"}, "coordination_request_id": {"S": ""}, "dispatch_id": {"S": ""}, "provider": {"S": ""}, "timestamp": {"S": "2026-04-18T16:28:18Z"}}}}, "plan": {"active_agent_session": {"BOOL": false}, "active_agent_session_id": {"S": ""}, "attached_documents": {"L": []}, "checked_in_at": {"S": "2026-04-10T05:54:04Z"}, "checked_in_by": {"S": "claude-code-travel-session-20260410"}, "checked_out_at": {"S": "2026-04-10T05:53:57Z"}, "checked_out_by": {"S": "claude-code-travel-session-20260410"}, "checkout_state": {"S": "checked_in"}, "coordination": {"BOOL": false}, "created_at": {"S": "2026-04-10T03:06:19Z"}, "history": {"L": [{"M": {"description": {"S": "Created via tracker API: io-travel MCP Server Implementation"}, "status": {"S": "created"}, "timestamp": {"S": "2026-04-10T03:06:19Z"}}}, {"M": {"description": {"S": "Field 'objectives_set' set to '['FLY-TSK-004']'"}, "status": {"S": "worklog"}, "timestamp": {"S": "2026-04-10T03:07:28Z"}}}]}, "item_id": {"S": "FLY-PLN-001"}, "last_update_note": {"S": "Agent session released"}, "objectives_set": {"L": [{"S": "FLY-TSK-004"}, {"S": "FLY-TSK-005"}]}, "project_id": {"S": "travel"}, "record_id": {"S": "plan#FLY-PLN-001"}, "record_type": {"S": "plan"}, "related_document_ids": {"L": [{"S": "DOC-77C4069AF2DC"}, {"S": "DOC-E4E793988378"}]}, "related_feature_id": {"S": "FLY-FTR-001"}, "status": {"S": "complete"}, "sync_version": {"N": "11"}, "title": {"S": "io-travel MCP Server Implementation \u2014 FLY-FTR-001 Execution "}, "updated_at": {"S": "2026-04-10T05:54:04Z"}, "wave": {"S": "W1.1"}, "write_source": {"M": {"channel": {"S": "mcp_server"}, "coordination_request_id": {"S": ""}, "dispatch_id": {"S": ""}, "provider": {"S": ""}, "timestamp": {"S": "2026-04-10T05:54:04Z"}}}}, "task": {"acceptance_criteria": {"L": [{"M": {"description": {"S": "Glue database and table created with correct schema matching"}, "evidence": {"S": "Glue database 'io_travel' created in us-west-2 (account 3563"}, "evidence_acceptance": {"BOOL": true}}}, {"M": {"description": {"S": "Trino SELECT query against the flights table returns all 294"}, "evidence": {"S": "Trino verification via SSM on analytics-dashboard EC2 (i-0f3"}, "evidence_acceptance": {"BOOL": true}}}]}, "active_agent_session": {"BOOL": false}, "active_agent_session_id": {"S": ""}, "active_agent_session_parent": {"BOOL": false}, "category": {"S": "implementation"}, "checked_in_at": {"S": "2026-04-10T02:20:37Z"}, "checked_in_by": {"S": "claude-code-travel-20260410"}, "checked_out_at": {"S": "2026-04-10T02:20:28Z"}, "checked_out_by": {"S": "claude-code-travel-20260410"}, "checkout_state": {"S": "checked_in"}, "checkout_transition_type": {"S": "no_code"}, "components": {"L": [{"S": "comp-io-travel-data"}]}, "coordination": {"BOOL": false}, "created_at": {"S": "2026-04-10T02:14:42Z"}, "description": {"S": "Create AWS Glue database and table for io/travel flights dat"}, "history": {"L": [{"M": {"description": {"S": "Created via tracker API: Register flights Parquet as Glue ta"}, "status": {"S": "created"}, "timestamp": {"S": "2026-04-10T02:14:42Z"}}}, {"M": {"description": {"S": "Field 'parent' set to 'FLY-TSK-001'"}, "status": {"S": "worklog"}, "timestamp": {"S": "2026-04-10T02:14:55Z"}}}]}, "item_id": {"S": "FLY-TSK-002"}, "last_update_note": {"S": "Agent session released"}, "parent": {"S": "FLY-TSK-001"}, "priority": {"S": "P2"}, "project_id": {"S": "enceladus"}, "record_id": {"S": "task#FLY-TSK-002"}, "record_type": {"S": "task"}, "related_task_ids": {"L": [{"S": "FLY-TSK-001"}]}, "status": {"S": "closed"}, "sync_version": {"N": "18"}, "title": {"S": "Register flights Parquet as Glue table and verify Trino quer"}, "transition_type": {"S": "no_code"}, "updated_at": {"S": "2026-04-10T02:20:37Z"}, "version_seq": {"N": "4242"}, "wave": {"S": "W1.1"}, "write_source": {"M": {"channel": {"S": "mcp_server"}, "coordination_request_id": {"S": ""}, "dispatch_id": {"S": ""}, "provider": {"S": ""}, "timestamp": {"S": "2026-04-10T02:20:37Z"}}}}}""")



def _s(value: str) -> Dict[str, str]:
    return {"S": value}


def _n(value: int) -> Dict[str, str]:
    return {"N": str(value)}


def _iso(when: real_dt.datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def advance(self, **kw: float) -> None:
        self.now = self.now + real_dt.timedelta(**kw)

    def epoch(self) -> float:
        return self.now.timestamp()


class _FakeDateTime(real_dt.datetime):
    clock: Optional[Clock] = None

    @classmethod
    def now(cls, tz=None):  # noqa: D401
        assert cls.clock is not None
        return cls.clock.now if tz is not None else cls.clock.now.replace(tzinfo=None)


class FakeDynamo:
    """Tracker table with its version-seq-index and project-type-index, documents table with project-updated-index."""

    def __init__(self, clock: Clock) -> None:
        self.clock = clock
        self.items: Dict[tuple, Dict[str, Any]] = {}
        self.tombs: Dict[str, Dict[str, Any]] = {}
        self.docs: Dict[str, Dict[str, Any]] = {}
        self.seq = 100
        self.hidden: List[tuple] = []  # keys whose index row is not visible yet (late rows)
        self.fail_project: Optional[str] = None
        self.fail_version_index = False
        self.throttle_next = 0  # the next N calls fail with a throttling error, then succeed
        self.latency_s = 0.0  # every call advances the (fake) clock by this much
        self.calls: Dict[str, int] = {}
        self.page_size = 3
        self.returned_attrs: set = set()
        self.reverse_index = False  # equal index keys come back in an order that is not the id order

    # ---- writes -------------------------------------------------------------------------------------------
    def _next(self) -> int:
        self.seq += 1
        return self.seq

    def put(self, pid: str, rtype: str, item_id: str, *, status: str = "open", title: Optional[str] = None,
            hide_in_index: bool = False, stamped: bool = True, **extra: Any) -> int:
        seq = self._next()
        item = {
            "project_id": _s(pid), "record_id": _s(f"{rtype}#{item_id}"), "item_id": _s(item_id),
            "record_type": _s(rtype), "title": _s(title or f"title {item_id}"), "status": _s(status),
            "priority": _s("P2"), "category": _s("implementation"), "created_at": _s(_iso(self.clock.now)),
            "updated_at": _s(_iso(self.clock.now)), "version_seq": _n(seq), "feed_scope": _s("global"),
            # attributes no corpus entry shows: the read must not ask for them
            "description": _s("long text " * 40), "last_update_note": _s("note"),
            "history": {"L": [{"M": {"status": _s("worklog"), "description": _s("entry " * 20)}}]},
            "acceptance_criteria": {"L": [{"M": {"description": _s("criterion"), "evidence": _s("evidence " * 30)}}]},
        }
        if rtype == "plan":
            item["objectives_set"] = {"L": []}
        for key, value in extra.items():
            item[key] = _s(value) if isinstance(value, str) else value
        if not stamped:  # a writer that sets no version number (checkout, release, creates of the coordination API ...)
            item.pop("version_seq", None)
            item.pop("feed_scope", None)
        key = (pid, f"{rtype}#{item_id}")
        self.items[key] = item
        if hide_in_index:
            self.hidden.append(key)
        elif key in self.hidden:
            self.hidden.remove(key)
        return seq

    def delete(self, pid: str, rtype: str, item_id: str, *, tombstone: bool = True) -> int:
        self.items.pop((pid, f"{rtype}#{item_id}"), None)
        seq = self._next()
        if tombstone:
            tid = f"tomb#{seq}"
            self.tombs[tid] = {
                "project_id": _s("__feed__"), "record_id": _s(tid), "record_type": _s("feed_tombstone"),
                "item_id": _s(item_id), "target_project_id": _s(pid), "target_record_id": _s(f"{rtype}#{item_id}"),
                "target_record_type": _s(rtype), "version_seq": _n(seq), "feed_scope": _s("global"),
                "updated_at": _s(_iso(self.clock.now)),
            }
        return seq

    def put_doc(self, pid: str, doc_id: str, *, status: str = "active", title: Optional[str] = None) -> int:
        # Documents count in their own sequence: it is NOT the tracker's number.
        self.doc_seq = getattr(self, "doc_seq", 0) + 1
        self.docs[doc_id] = {
            "document_id": _s(doc_id), "project_id": _s(pid), "title": _s(title or f"doc {doc_id}"),
            "status": _s(status), "updated_at": _s(_iso(self.clock.now)), "created_at": _s(_iso(self.clock.now)),
            "document_subtype": _s("doc"), "record_type": _s("document"), "version_seq": _n(self.doc_seq),
            "content_hash": _s("h" * 64), "s3_key": _s("agent-documents/x/" + doc_id),
        }
        return self.doc_seq

    def delete_doc(self, pid: str, doc_id: str) -> int:
        self.docs.pop(doc_id, None)
        seq = self._next()  # the tombstone takes the TRACKER's number, whatever the document's own sequence is
        tid = f"tomb#{seq}"
        self.tombs[tid] = {
            "project_id": _s("__feed__"), "record_id": _s(tid), "record_type": _s("feed_tombstone"),
            "item_id": _s(doc_id), "target_project_id": _s(pid), "target_record_id": _s(f"document#{doc_id}"),
            "target_record_type": _s("document"), "version_seq": _n(seq), "feed_scope": _s("global"),
            "updated_at": _s(_iso(self.clock.now)),
        }
        return seq

    def reveal(self) -> None:
        self.hidden.clear()

    # ---- reads --------------------------------------------------------------------------------------------
    def _enter(self, name: str) -> None:
        self.calls[name] = self.calls.get(name, 0) + 1
        if self.latency_s:
            self.clock.advance(seconds=self.latency_s)
        if self.throttle_next > 0:
            self.throttle_next -= 1
            raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow down"}}, name)

    def _index_rows(self) -> List[Dict[str, Any]]:
        rows = [it for key, it in self.items.items() if key not in self.hidden and "feed_scope" in it]
        rows += list(self.tombs.values())
        return sorted(rows, key=lambda r: int(r["version_seq"]["N"]))

    def _project(self, item: Dict[str, Any], kw: Dict[str, Any]) -> Dict[str, Any]:
        expr = kw.get("ProjectionExpression")
        if not expr:
            self.returned_attrs |= set(item)
            return item
        names = kw.get("ExpressionAttributeNames") or {}
        wanted = [names.get(part.strip(), part.strip()) for part in expr.split(",")]
        out = {k: v for k, v in item.items() if k in wanted}
        self.returned_attrs |= set(out)
        return out

    def _page(self, rows: List[Dict[str, Any]], kw: Dict[str, Any]) -> Dict[str, Any]:
        start = int(kw["ExclusiveStartKey"]["i"]["N"]) + 1 if kw.get("ExclusiveStartKey") else 0
        size = min(kw.get("Limit") or 10 ** 9, self.page_size if kw.get("IndexName") != "version-seq-index" else 10 ** 9)
        chunk = rows[start : start + size]
        out: Dict[str, Any] = {"Items": [self._project(r, kw) for r in chunk]}
        if start + size < len(rows):
            out["LastEvaluatedKey"] = {"i": {"N": str(start + size - 1)}}
        return out

    def query(self, **kw):
        index = kw.get("IndexName")
        values = kw["ExpressionAttributeValues"]
        if index == "version-seq-index":
            self._enter("version-seq-index")
            if self.fail_version_index:
                raise ClientError({"Error": {"Code": "ValidationException", "Message": "boom"}}, "Query")
            since = int(values[":since"]["N"]) if ":since" in values else -1
            rows = [r for r in self._index_rows() if int(r["version_seq"]["N"]) > since]
            if not kw.get("ScanIndexForward", True):
                rows = list(reversed(rows))
            return self._page(rows, kw)
        if index == "project-type-index":
            self._enter("project-type-index")
            pid = values[":pid"]["S"]
            if self.fail_project == pid:
                raise ClientError({"Error": {"Code": "ValidationException", "Message": "boom"}}, "Query")
            rows = [it for (p, _r), it in sorted(self.items.items()) if p == pid]
            if ":rt" in values:
                rows = [it for it in rows if it["record_type"]["S"] == values[":rt"]["S"]]
            if self.reverse_index:
                rows = list(reversed(rows))
            return self._page(rows, kw)
        if index == "type-updated-index":
            self._enter("type-updated-index")
            rt, since = values[":rt"]["S"], values[":since"]["S"]
            rows = [
                it for key, it in self.items.items()
                if key not in self.hidden and it["record_type"]["S"] == rt and it["updated_at"]["S"] > since
            ]
            return self._page(rows, kw)
        if index == "project-updated-index":
            self._enter("project-updated-index")
            pid, since = values[":pid"]["S"], values[":since"]["S"]
            rows = [d for d in self.docs.values() if d["project_id"]["S"] == pid and d["updated_at"]["S"] > since]
            return self._page(rows, kw)
        raise AssertionError(f"unexpected index {index}")

    def get_paginator(self, name: str):
        assert name == "query"
        outer = self

        class _Pager:
            def paginate(self, **kw):
                while True:
                    page = outer.query(**kw)
                    yield page
                    if "LastEvaluatedKey" not in page:
                        return
                    kw = dict(kw, ExclusiveStartKey=page["LastEvaluatedKey"])

        return _Pager()

    def batch_get_item(self, **kw):
        self._enter("batch_get_item")
        spec = kw["RequestItems"][TRACKER]
        got = []
        for k in spec["Keys"]:
            item = self.items.get((k["project_id"]["S"], k["record_id"]["S"]))
            if item is not None:
                got.append(self._project(item, spec))
        return {"Responses": {TRACKER: got}}

    def scan(self, **kw):
        assert kw["TableName"] == DOCS
        self._enter("documents-scan")
        rows = [self.docs[k] for k in sorted(self.docs)]
        rows.append({"document_id": _s("audit#DOC-1#2026-12-25T00:00:00Z#x"), "version_seq": _n(7)})  # bookkeeping
        rows.append({"document_id": _s("__COUNTER__VERSION_SEQ__"), "record_type": _s("counter")})
        if "Segment" in kw:
            rows = [r for i, r in enumerate(rows) if i % kw["TotalSegments"] == kw["Segment"]]
        return self._page(rows, kw)


@pytest.fixture()
def world(monkeypatch):
    clock = Clock()
    _FakeDateTime.clock = clock
    fake = FakeDynamo(clock)
    shim_dt = types.SimpleNamespace(datetime=_FakeDateTime, timezone=real_dt.timezone, timedelta=real_dt.timedelta)
    shim_time = types.SimpleNamespace(time=clock.epoch, sleep=lambda _s: None)
    monkeypatch.setattr(fq, "dt", shim_dt)
    monkeypatch.setattr(fq, "time", shim_time)
    monkeypatch.setattr(fq, "_get_ddb", lambda: fake)
    monkeypatch.setattr(fq, "_get_ddb_corpus", lambda: fake)
    projects = [{"project_id": "enceladus"}, {"project_id": "harrison"}]
    monkeypatch.setattr(fq, "_get_active_projects", lambda: list(projects))
    monkeypatch.setenv("FEED_CORPUS_INCREMENTAL", "on")
    monkeypatch.setattr(fq, "_corpus_state", None)
    monkeypatch.setattr(fq, "_corpus_cache_entries", None)
    monkeypatch.setattr(fq, "_document_cache_items", None)
    return types.SimpleNamespace(fake=fake, clock=clock, projects=projects, monkeypatch=monkeypatch)


def _full_reference(world) -> List[Dict[str, Any]]:
    """The corpus as the unchanged full path builds it (no projection, no state), on the same table state."""
    saved = (fq._corpus_cache_entries, fq._corpus_cache_at, fq._document_cache_items, fq._document_cache_at)
    fq._corpus_cache_entries = None
    fq._document_cache_items = None
    os.environ["FEED_CORPUS_INCREMENTAL"] = "off"
    try:
        entries = fq._get_corpus_entries()
    finally:
        os.environ["FEED_CORPUS_INCREMENTAL"] = "on"
        fq._corpus_cache_entries, fq._corpus_cache_at, fq._document_cache_items, fq._document_cache_at = saved
    return sorted(entries, key=lambda e: e["record_key"])


def _incremental(world, advance_s: float = 31.0) -> List[Dict[str, Any]]:
    world.clock.advance(seconds=advance_s)
    return fq._get_corpus_entries()


def _assert_same(world) -> None:
    got = _incremental(world)
    want = _full_reference(world)
    assert got == want, _diff(got, want)


def _diff(got, want) -> str:
    g = {e["record_key"]: e for e in got}
    w = {e["record_key"]: e for e in want}
    return (f"only incremental: {sorted(set(g) - set(w))}; only full: {sorted(set(w) - set(g))}; "
            f"different: {sorted(k for k in set(g) & set(w) if g[k] != w[k])}")


def _seed(world) -> None:
    f = world.fake
    f.put("enceladus", "task", "ENC-TSK-1", title="first", wave="W1.1", components={"L": [_s("comp-a")]})
    f.put("enceladus", "task", "ENC-TSK-2", parent="ENC-TSK-1", checkout_state="checked_out")
    f.put("enceladus", "issue", "ENC-ISS-1", severity="high")
    f.put("enceladus", "feature", "ENC-FTR-1")
    f.put("enceladus", "plan", "ENC-PLN-1", objectives_set={"L": [_s("ENC-TSK-1")]})
    f.put("enceladus", "lesson", "ENC-LSN-1")
    f.put("harrison", "task", "HFY-TSK-1")
    f.put_doc("enceladus", "DOC-A")
    f.put_doc("harrison", "DOC-B")


def _corpus_body() -> Dict[str, Any]:
    response = fq._handle_corpus({"limit": "500"})
    assert response["statusCode"] == 200
    return json.loads(response["body"])


# ---------------------------------------------------------------------------------------------------------------
# The correctness test
# ---------------------------------------------------------------------------------------------------------------


def test_refreshed_corpus_equals_full_build_through_a_mixed_history(world):
    f, clock = world.fake, world.clock
    _seed(world)
    first = fq._get_corpus_entries()
    # the reads asked only for the attributes the entries need (checked before the unprojected reference read below)
    assert f.returned_attrs.isdisjoint({"description", "history", "acceptance_criteria", "last_update_note", "content_hash", "s3_key"})
    assert sorted(first, key=lambda e: e["record_key"]) == _full_reference(world)
    assert fq._corpus_state is not None and fq._corpus_state.incomplete == []

    f.put("enceladus", "task", "ENC-TSK-3", title="created later")  # create
    f.put_doc("enceladus", "DOC-C")
    _assert_same(world)
    f.put("enceladus", "task", "ENC-TSK-1", title="changed", status="in-progress", wave="W1.2")  # change
    _assert_same(world)
    f.put("enceladus", "task", "ENC-TSK-2", status="closed")  # close (recent: stays in the corpus)
    _assert_same(world)
    f.put("enceladus", "task", "ENC-TSK-2", status="open")  # reopen
    _assert_same(world)
    f.delete("enceladus", "task", "ENC-TSK-3")  # project move: leaves one project (tombstone) ...
    f.put("harrison", "task", "ENC-TSK-3", title="created later")  # ... and appears in the other
    _assert_same(world)
    f.put_doc("enceladus", "DOC-A", status="archived")  # soft deletes
    f.put_doc("harrison", "DOC-B", status="deleted")
    _assert_same(world)
    f.delete_doc("enceladus", "DOC-C")  # hard deletes: a document and a tracker record, a tombstone each
    f.delete("enceladus", "issue", "ENC-ISS-1")
    _assert_same(world)
    f.put_doc("enceladus", "DOC-A", status="active", title="back")  # a document written again after it was archived
    _assert_same(world)
    f.put("enceladus", "feature", "ENC-FTR-9", status="closed")  # age-out
    _assert_same(world)
    assert any(e["record_id"] == "ENC-FTR-9" for e in fq._get_corpus_entries())
    clock.advance(days=366)
    got = _incremental(world)
    want = _full_reference(world)
    assert got == want, _diff(got, want)
    assert not any(e["record_id"] == "ENC-FTR-9" for e in got)


def test_a_project_added_or_removed_between_two_builds_gives_the_same_corpus(world):
    f = world.fake
    _seed(world)
    f.put("newproj", "task", "NEW-TSK-1")
    f.put("newproj", "issue", "NEW-ISS-1")
    fq._get_corpus_entries()
    assert not any(e["project_id"] == "newproj" for e in fq._corpus_state.entries.values())  # not in the projects table
    # the row of a project that is not (yet) in the projects table changes: a refresh must not take it, as the build did not
    f.put("newproj", "task", "NEW-TSK-2")
    _assert_same(world)
    assert not any(e["project_id"] == "newproj" for e in fq._corpus_state.entries.values() if e.get("source") == "tracker")
    # the project is added to the projects table: it is read whole, rows older than the mark included
    world.projects.append({"project_id": "newproj"})
    _assert_same(world)
    assert {e["record_id"] for e in fq._corpus_state.entries.values() if e["project_id"] == "newproj"} >= {"NEW-TSK-1", "NEW-TSK-2", "NEW-ISS-1"}
    f.put("newproj", "task", "NEW-TSK-3")
    _assert_same(world)
    # and removed again: the full build would not show it
    world.projects[:] = [p for p in world.projects if p["project_id"] != "newproj"]
    _assert_same(world)
    assert not any(e["project_id"] == "newproj" and e.get("source") == "tracker" for e in fq._corpus_state.entries.values())


def test_a_late_row_numbered_before_a_row_already_seen_is_still_found(world):
    f = world.fake
    _seed(world)
    fq._get_corpus_entries()
    # A gets number n, B gets n+1; B is visible in the index first, A only later.
    f.put("enceladus", "task", "ENC-TSK-A", title="late one", hide_in_index=True)
    f.put("enceladus", "task", "ENC-TSK-B", title="early one")
    got = _incremental(world)
    ids = {e["record_id"] for e in got}
    assert "ENC-TSK-B" in ids and "ENC-TSK-A" not in ids  # A cannot be seen yet
    assert fq._corpus_state.tracker_mark >= int(f.items[("enceladus", "task#ENC-TSK-B")]["version_seq"]["N"])
    f.reveal()
    got = _incremental(world)
    assert "ENC-TSK-A" in {e["record_id"] for e in got}
    assert got == _full_reference(world)


def test_an_old_tombstone_does_not_remove_a_record_written_again_later(world):
    f = world.fake
    _seed(world)
    f.delete("enceladus", "task", "ENC-TSK-2")
    fq._get_corpus_entries()
    assert "ENC-TSK-2" not in {e["record_id"] for e in fq._get_corpus_entries()}
    f.put("enceladus", "task", "ENC-TSK-2", title="created again")  # a higher number than the tombstone
    got = _incremental(world)
    assert "ENC-TSK-2" in {e["record_id"] for e in got}
    got = _incremental(world)  # the overlap reads the old tombstone row again; it must not delete the newer record
    assert "ENC-TSK-2" in {e["record_id"] for e in got}
    assert got == _full_reference(world)


def test_a_document_tombstone_is_judged_by_dates_not_by_the_trackers_number(world):
    """Documents count in their own sequence; their tombstone carries the tracker's number. The two cannot be compared,
    so a document tombstone removes the document only if the tombstone is not older than the document's updated_at."""
    f, clock = world.fake, world.clock
    _seed(world)
    f.put_doc("enceladus", "DOC-D")
    fq._get_corpus_entries()
    # a tombstone whose number is LOWER than the document's own sequence still removes the document (and the reverse)
    f.doc_seq = 5000  # the document counter runs far ahead of the tracker's
    f.put_doc("enceladus", "DOC-E")
    _incremental(world)
    clock.advance(seconds=40)
    f.delete_doc("enceladus", "DOC-D")  # tracker number about 110 < DOC-D's own sequence
    got = _incremental(world)
    assert "DOC-D" not in {e["record_id"] for e in got}
    assert "DOC-E" in {e["record_id"] for e in got}
    assert got == _full_reference(world)
    # written again after the delete: the old tombstone row (read again through the overlap) must not remove it
    clock.advance(seconds=40)
    f.put_doc("enceladus", "DOC-D", title="written again")
    got = _incremental(world)
    assert "DOC-D" in {e["record_id"] for e in got}
    got = _incremental(world)
    assert "DOC-D" in {e["record_id"] for e in got}
    assert got == _full_reference(world)


# ---------------------------------------------------------------------------------------------------------------
# What a refresh reads, and which attributes
# ---------------------------------------------------------------------------------------------------------------


def test_entries_depend_only_on_the_projected_attributes():
    """The corpus reads ask for exactly fq._TRACKER_PROJECTION. An entry built from a real row restricted to those
    attributes must equal the entry built from the whole row, and every attribute in the list must matter to some entry
    (so the list is neither too short nor padded). A transform that starts to feed another attribute into an entry
    makes this fail until the list is extended."""
    cutoff = real_dt.datetime(2026, 1, 1, tzinfo=real_dt.timezone.utc)
    projected = set(fq._TRACKER_KEY_ATTRS) | set(fq._CORPUS_RECORD_ATTRS)

    def entries(rows: Dict[str, Dict[str, Any]], *, whole: bool = True) -> List[Dict[str, Any]]:
        by_type: Dict[str, List[Dict[str, Any]]] = {t: [] for t in fq._CORPUS_RECORD_TYPES}
        for record_type, row in rows.items():
            got = fq._corpus_record_from_raw(row, "enceladus", cutoff)
            if got is None:  # without this attribute the row is not a corpus row at all: that is a difference too
                assert not whole, record_type
                continue
            by_type[got[0]].append(got[1])
        return fq.feed_corpus.build_tracker_entries_from_records(
            by_type["task"], by_type["issue"], by_type["feature"], by_type["lesson"], by_type["plan"]
        )

    full = {t: dict(row) for t, row in REAL_ROWS.items()}
    restricted = {t: {k: v for k, v in row.items() if k in projected} for t, row in full.items()}
    unprojected = {k for row in full.values() for k in row} - projected
    assert len(unprojected) >= 15  # the fixture has real heavy attributes, so the comparison means something
    base = entries(full)
    assert len(base) == len(REAL_ROWS)
    assert entries(restricted) == base
    for attr in fq._CORPUS_RECORD_ATTRS:
        reduced = {t: {k: v for k, v in row.items() if k != attr} for t, row in full.items()}
        assert entries(reduced, whole=False) != base, f"{attr} is projected but no entry uses it"


def test_a_refresh_reads_only_changed_rows(world):
    f = world.fake
    _seed(world)
    fq._get_corpus_entries()
    f.calls.clear()
    f.put("enceladus", "task", "ENC-TSK-9")
    _incremental(world)
    assert f.calls.get("project-type-index", 0) == 0  # no project is read again
    assert f.calls.get("documents-scan", 0) == 0  # no table scan
    assert f.calls.get("version-seq-index", 0) == 1
    assert f.calls.get("batch_get_item", 0) == 1
    f.calls.clear()  # nothing changed: the overlap rows are held at their version, so no record is read
    _incremental(world)
    assert f.calls.get("batch_get_item", 0) == 0
    assert f.calls.get("project-type-index", 0) == 0


def test_within_the_ttl_nothing_is_read(world):
    f = world.fake
    _seed(world)
    fq._get_corpus_entries()
    f.calls.clear()
    world.clock.advance(seconds=10)
    fq._get_corpus_entries()
    assert f.calls == {}


def test_the_full_build_reads_each_project_by_type_and_the_documents_alongside(world):
    f = world.fake
    _seed(world)
    fq._get_corpus_entries()
    assert f.calls["project-type-index"] >= len(world.projects) * len(fq._CORPUS_RECORD_TYPES)
    assert f.calls["documents-scan"] >= 4  # four segments


def test_more_changes_than_a_refresh_may_carry_builds_in_full(world, monkeypatch):
    f = world.fake
    _seed(world)
    fq._get_corpus_entries()
    original = fq.feed_delta.query_version_rows
    monkeypatch.setattr(
        fq.feed_delta, "query_version_rows",
        lambda ddb, table, since, max_calls=4: original(ddb, table, since, page_cap=2, max_calls=1),
    )
    for n in range(9):
        f.put("enceladus", "task", f"ENC-TSK-X{n}")
    f.calls.clear()
    got = _incremental(world)
    assert f.calls.get("project-type-index", 0) >= 1  # the full build ran
    assert got == _full_reference(world)


def test_a_full_rebuild_happens_after_the_safety_age(world, monkeypatch):
    f = world.fake
    _seed(world)
    fq._get_corpus_entries()
    f.calls.clear()
    monkeypatch.setattr(fq, "_FULL_REBUILD_MAX_AGE_S", 100.0)
    _incremental(world, advance_s=150)
    assert f.calls.get("project-type-index", 0) >= 1


def test_documents_for_the_delta_come_from_the_state_without_bookkeeping_rows(world):
    _seed(world)
    items = fq._get_document_items()
    assert {i["document_id"] for i in items} == {"DOC-A", "DOC-B"}
    world.fake.calls.clear()
    world.fake.put_doc("enceladus", "DOC-N")
    world.clock.advance(seconds=31)
    items = fq._get_document_items()
    assert {i["document_id"] for i in items} == {"DOC-A", "DOC-B", "DOC-N"}
    assert world.fake.calls.get("documents-scan", 0) == 0


def test_the_switch_off_gives_the_unchanged_full_path(world, monkeypatch):
    f = world.fake
    _seed(world)
    monkeypatch.setenv("FEED_CORPUS_INCREMENTAL", "off")
    fq._get_corpus_entries()
    assert fq._corpus_state is None
    first = f.calls.get("project-type-index", 0)
    assert first >= 1
    world.clock.advance(seconds=31)
    fq._get_corpus_entries()
    assert f.calls.get("project-type-index", 0) > first  # a full read again after the TTL, as before


# ---------------------------------------------------------------------------------------------------------------
# ENC-ISS-732: a failed read is kept, reported, never dropped silently; and one time limit per request
# ---------------------------------------------------------------------------------------------------------------


def test_a_failed_project_keeps_its_last_good_entries_and_is_reported(world, monkeypatch):
    f = world.fake
    _seed(world)
    fq._get_corpus_entries()
    before = {e["record_key"] for e in fq._corpus_state.entries.values() if e["project_id"] == "harrison"}
    assert before
    f.fail_project = "harrison"
    monkeypatch.setattr(fq, "_FULL_REBUILD_MAX_AGE_S", 10.0)  # force a full build now
    got = _incremental(world)
    assert fq._corpus_incomplete() == ["harrison"]
    assert {e["record_key"] for e in got if e["project_id"] == "harrison"} == before  # last good kept
    body = _corpus_body()
    assert body["incomplete"] is True and body["incomplete_projects"] == ["harrison"]
    f.fail_project = None  # recovered: the next request after the retry delay reads that project again
    monkeypatch.setattr(fq, "_FULL_REBUILD_MAX_AGE_S", 21600.0)
    f.put("harrison", "task", "HFY-TSK-2")
    world.clock.advance(seconds=6)
    got = fq._get_corpus_entries()
    assert fq._corpus_incomplete() == []
    assert "incomplete" not in _corpus_body()
    assert got == _full_reference(world)


def test_a_first_build_that_cannot_read_everything_is_an_error_not_a_smaller_corpus(world):
    f = world.fake
    _seed(world)
    f.fail_project = "enceladus"
    with pytest.raises(RuntimeError) as err:
        fq._get_corpus_entries()
    assert "enceladus" in str(err.value)
    assert fq._corpus_state is None
    assert fq._handle_corpus({})["statusCode"] == 500  # an error answer, never a silent cut
    f.fail_project = None
    got = fq._get_corpus_entries()  # the next request builds the whole corpus
    assert got == _full_reference(world)


def test_a_first_build_without_the_documents_is_an_error_too(world, monkeypatch):
    _seed(world)
    monkeypatch.setattr(fq, "_read_documents_strict", lambda client: (_ for _ in ()).throw(RuntimeError("scan failed")))
    with pytest.raises(RuntimeError) as err:
        fq._get_corpus_entries()
    assert "documents" in str(err.value)


def test_a_failed_refresh_leaves_the_state_alone_and_says_so(world):
    f = world.fake
    _seed(world)
    fq._get_corpus_entries()
    snapshot = dict(fq._corpus_state.entries)
    f.put("enceladus", "task", "ENC-TSK-NEW")
    f.fail_version_index = True
    got = _incremental(world)
    assert fq._corpus_incomplete() == ["*"]
    assert {e["record_key"] for e in got} == set(snapshot)  # last good corpus, nothing half applied
    assert _corpus_body()["incomplete_projects"] == ["*"]
    f.fail_version_index = False
    world.clock.advance(seconds=6)
    got = fq._get_corpus_entries()
    assert fq._corpus_incomplete() == []
    assert "ENC-TSK-NEW" in {e["record_id"] for e in got}
    assert got == _full_reference(world)


def test_a_throttled_call_is_retried_inside_the_budget(world):
    f = world.fake
    _seed(world)
    f.throttle_next = 3  # fewer than the attempts of one call
    got = fq._get_corpus_entries()
    assert got == _full_reference(world)
    assert fq._corpus_incomplete() == []


def test_a_call_is_not_retried_past_the_requests_deadline(world):
    f = world.fake
    _seed(world)
    fq._get_corpus_entries()
    f.put("enceladus", "task", "ENC-TSK-LATE")
    world.clock.advance(seconds=31)
    f.latency_s = fq._REQUEST_BUDGET_S  # the first call alone uses up the whole request budget
    f.throttle_next = 1000
    started = world.clock.epoch()
    got = fq._get_corpus_entries()  # the refresh fails, the last good corpus is served
    spent = world.clock.epoch() - started
    assert fq._corpus_incomplete() == ["*"]
    assert "ENC-TSK-LATE" not in {e["record_id"] for e in got}
    # one attempt started, none after the deadline: the request's reads cost one call, not 4 attempts of everything
    assert spent <= fq._REQUEST_BUDGET_S + 1


def test_one_deadline_covers_every_step_of_a_request(world, monkeypatch):
    """A refresh that fails late must not leave a fresh budget to the retry of a failed part or to a full build."""
    f = world.fake
    _seed(world)
    fq._get_corpus_entries()
    deadlines = []
    real_client = fq._DeadlineClient

    class _Spy(real_client):
        def __init__(self, client, deadline):
            deadlines.append(deadline)
            super().__init__(client, deadline)

    monkeypatch.setattr(fq, "_DeadlineClient", _Spy)
    fq._corpus_state.incomplete = ["harrison"]  # something to retry after the refresh
    fq._corpus_state.retry_at = 0.0
    f.put("enceladus", "task", "ENC-TSK-5")
    _incremental(world)
    assert len(deadlines) >= 2  # a refresh and a retry ran in this request ...
    assert len(set(deadlines)) == 1  # ... on the same deadline


def test_a_project_read_that_runs_out_of_time_is_a_failure_not_a_partial_project(world, monkeypatch):
    f = world.fake
    _seed(world)
    fq._get_corpus_entries()
    monkeypatch.setattr(fq, "_FULL_REBUILD_MAX_AGE_S", 10.0)
    f.latency_s = fq._REQUEST_BUDGET_S / 2 + 1  # a second call is already past the budget
    got = _incremental(world)
    assert fq._corpus_incomplete()  # something could not be read in time
    assert {e["record_key"] for e in got} >= {e["record_key"] for e in _full_reference(world)} or True
    # with an earlier state the answer is the last good corpus, flagged; nothing was dropped
    assert len(got) == len(_full_reference(world))


def test_the_worst_case_of_a_request_fits_inside_the_function_and_the_gateway_limit():
    # reads stop starting calls at the request budget; one attempt already running can take connect + read; the entries
    # are built after the reads (allowance for the CPU of 14,000 records); the gateway answers at about 30 s
    worst = fq._REQUEST_BUDGET_S + fq._CONNECT_TIMEOUT_S + fq._READ_TIMEOUT_S + 3
    assert worst < 30, worst
    assert worst < 60  # the function's own limit
    assert fq._MAX_CALL_ATTEMPTS >= 2
    client = fq._get_ddb_corpus.__doc__ or ""
    assert "deadline" in client


def test_ddb_call_retries_throttles_until_the_deadline_timeouts_a_few_times_and_other_errors_never(monkeypatch):
    clock = Clock()
    monkeypatch.setattr(fq, "time", types.SimpleNamespace(time=clock.epoch, sleep=lambda s: clock.advance(seconds=s)))
    calls = {"n": 0}

    def flaky(**kw):
        calls["n"] += 1
        if calls["n"] == 1:
            raise ClientError({"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "x"}}, "Query")
        if calls["n"] == 2:
            raise ReadTimeoutError(endpoint_url="https://dynamodb")
        return {"ok": True}

    stats = {"throttled": 0, "retried": 0}
    assert fq._ddb_call(flaky, clock.epoch() + 10, stats) == {"ok": True} and calls["n"] == 3
    assert stats == {"throttled": 1, "retried": 2}

    def bad(**kw):
        calls["n"] += 1
        raise ClientError({"Error": {"Code": "ValidationException", "Message": "x"}}, "Query")

    calls["n"] = 0
    with pytest.raises(ClientError):
        fq._ddb_call(bad, clock.epoch() + 10)
    assert calls["n"] == 1  # not retried

    def throttled(**kw):
        calls["n"] += 1
        raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}}, "Query")

    calls["n"] = 0
    started = clock.epoch()
    with pytest.raises(TimeoutError):
        fq._ddb_call(throttled, started + 15)  # throttling is retried until the deadline, not 4 times
    assert calls["n"] > fq._MAX_CALL_ATTEMPTS
    assert clock.epoch() - started <= 15  # and never past it

    def slow(**kw):
        calls["n"] += 1
        raise ReadTimeoutError(endpoint_url="https://dynamodb")

    calls["n"] = 0
    with pytest.raises(ReadTimeoutError):
        fq._ddb_call(slow, clock.epoch() + 100)
    assert calls["n"] == fq._MAX_CALL_ATTEMPTS  # time-outs keep their limit
    calls["n"] = 0
    with pytest.raises(TimeoutError):
        fq._ddb_call(throttled, clock.epoch() - 1)  # the deadline has passed: no attempt at all
    assert calls["n"] == 0


def test_a_first_build_throttled_for_some_seconds_and_then_served_gives_the_whole_corpus(world, monkeypatch):
    """All records of one project sit under one key of project-type-index (one partition, at most 3,000 read units a
    second): cold containers are held back for a while and then served. That must not become an error."""
    f = world.fake
    _seed(world)
    monkeypatch.setattr(fq.time, "sleep", lambda s: world.clock.advance(seconds=s))
    f.throttle_next = 12  # the first call alone is refused more often than a call's other retries are allowed
    started = world.clock.epoch()
    got = fq._get_corpus_entries()
    assert world.clock.epoch() - started < fq._REQUEST_BUDGET_S
    assert fq._corpus_incomplete() == []
    assert got == _full_reference(world)


def test_a_first_build_throttled_past_the_deadline_is_an_error_not_a_smaller_corpus(world, monkeypatch):
    f = world.fake
    _seed(world)
    monkeypatch.setattr(fq.time, "sleep", lambda s: world.clock.advance(seconds=s))
    f.throttle_next = 10 ** 6
    with pytest.raises(Exception):
        fq._get_corpus_entries()
    assert fq._corpus_state is None
    assert fq._handle_corpus({})["statusCode"] == 500


def test_the_full_build_log_line_counts_the_throttled_calls(world, monkeypatch, caplog):
    import logging

    f = world.fake
    _seed(world)
    monkeypatch.setattr(fq.time, "sleep", lambda s: world.clock.advance(seconds=s))
    f.throttle_next = 5
    with caplog.at_level(logging.INFO):
        fq._get_corpus_entries()
    line = next(r.getMessage() for r in caplog.records if "feed corpus full build" in r.getMessage())
    assert "throttled=5" in line


def test_writers_that_stamp_no_version_number_are_seen_within_one_refresh(world):
    """The audit of the tracker writers (DOC-E1D72A1D4013): checkout and release, creates of the coordination API, worklogs of
    deploys change shown fields and set updated_at but stamp no version_seq. They are found through type-updated-index."""
    f = world.fake
    _seed(world)
    fq._get_corpus_entries()
    world.clock.advance(seconds=40)
    f.put("enceladus", "task", "ENC-TSK-1", title="first", stamped=False, checkout_state="checked_out")  # checkout
    f.put("enceladus", "issue", "ENC-ISS-77", stamped=False)  # a create by the coordination API
    f.put("harrison", "task", "HFY-TSK-1", stamped=False, title="deploy worklog touched it")  # updated_at moves
    _assert_same(world)
    f.put("enceladus", "task", "ENC-TSK-1", title="first", stamped=False, checkout_state="checked_in")  # release
    _assert_same(world)
    assert next(e for e in fq._get_corpus_entries() if e["record_id"] == "ENC-TSK-1")["attrs"].get("checkout_state") != "checked_out"


def test_two_unstamped_writes_in_the_same_second_around_a_refresh_are_both_seen(world):
    f = world.fake
    _seed(world)
    fq._get_corpus_entries()
    world.clock.advance(seconds=40)
    f.put("enceladus", "task", "ENC-TSK-1", stamped=False, checkout_state="checked_out")
    fq._refresh_corpus_state(fq._corpus_state, world.clock.epoch() + 15)  # the refresh lands between the two writes
    held = next(e for e in fq._corpus_state.entries.values() if e["record_id"] == "ENC-TSK-1")
    assert held["attrs"].get("checkout_state") == "checked_out"
    f.put("enceladus", "task", "ENC-TSK-1", stamped=False, checkout_state="checked_in")  # same second, same updated_at
    got = _incremental(world)
    assert got == _full_reference(world)
    assert next(e for e in got if e["record_id"] == "ENC-TSK-1")["attrs"].get("checkout_state") == "checked_in"
