"""ENC-TSK-V04: the corpus built once and then refreshed equals the corpus built in full (ENC-ISS-A05, ENC-ISS-732).

The correctness test is the first one: for the same recorded table state, a fresh full build and the state that was built
once and refreshed after every change give the identical corpus, through creates, changes, closes, project moves, soft and
hard deletes, age-out, and a change that gets its version number before another but shows up in the index after it.
The tables are an in-memory fake that answers exactly the calls the function makes (Query on the three indexes,
BatchGetItem, Scan of the documents table); nothing here touches AWS."""

from __future__ import annotations

import datetime as real_dt
import importlib.util
import os
import types
from typing import Any, Dict, List, Optional

import pytest
from botocore.exceptions import ClientError

_SPEC = importlib.util.spec_from_file_location(
    "feed_query_lambda_v04", os.path.join(os.path.dirname(__file__), "lambda_function.py")
)
fq = importlib.util.module_from_spec(_SPEC)
assert _SPEC.loader is not None
_SPEC.loader.exec_module(fq)

T0 = real_dt.datetime(2026, 12, 25, 12, 0, 0, tzinfo=real_dt.timezone.utc)
TRACKER = fq.DYNAMODB_TABLE
DOCS = fq.DOCUMENTS_TABLE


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
        self.hidden_tombs: List[str] = []
        self.fail_project: Optional[str] = None
        self.fail_version_index = False
        self.calls: Dict[str, int] = {}
        self.page_size = 3

    # ---- writes -------------------------------------------------------------------------------------------
    def _next(self) -> int:
        self.seq += 1
        return self.seq

    def put(self, pid: str, rtype: str, item_id: str, *, status: str = "open", title: Optional[str] = None,
            hide_in_index: bool = False, **extra: Any) -> int:
        seq = self._next()
        item = {
            "project_id": _s(pid), "record_id": _s(f"{rtype}#{item_id}"), "item_id": _s(item_id),
            "record_type": _s(rtype), "title": _s(title or f"title {item_id}"), "status": _s(status),
            "priority": _s("P2"), "category": _s("implementation"), "created_at": _s(_iso(self.clock.now)),
            "updated_at": _s(_iso(self.clock.now)), "version_seq": _n(seq), "feed_scope": _s("global"),
        }
        if rtype == "plan":
            item["objectives_set"] = {"L": []}
        for key, value in extra.items():
            item[key] = _s(value) if isinstance(value, str) else value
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
            }
        return seq

    def put_doc(self, pid: str, doc_id: str, *, status: str = "active", title: Optional[str] = None) -> int:
        seq = self._next()
        self.docs[doc_id] = {
            "document_id": _s(doc_id), "project_id": _s(pid), "title": _s(title or f"doc {doc_id}"),
            "status": _s(status), "updated_at": _s(_iso(self.clock.now)), "created_at": _s(_iso(self.clock.now)),
            "document_subtype": _s("doc"), "record_type": _s("document"), "version_seq": _n(seq),
        }
        return seq

    def delete_doc(self, pid: str, doc_id: str) -> int:
        self.docs.pop(doc_id, None)
        seq = self._next()
        tid = f"tomb#{seq}"
        self.tombs[tid] = {
            "project_id": _s("__feed__"), "record_id": _s(tid), "record_type": _s("feed_tombstone"),
            "item_id": _s(doc_id), "target_project_id": _s(pid), "target_record_id": _s(f"document#{doc_id}"),
            "target_record_type": _s("document"), "version_seq": _n(seq), "feed_scope": _s("global"),
        }
        return seq

    def reveal(self) -> None:
        self.hidden.clear()

    # ---- reads --------------------------------------------------------------------------------------------
    def _count(self, name: str) -> None:
        self.calls[name] = self.calls.get(name, 0) + 1

    def _index_rows(self) -> List[Dict[str, Any]]:
        rows = [it for key, it in self.items.items() if key not in self.hidden]
        rows += list(self.tombs.values())
        return sorted(rows, key=lambda r: int(r["version_seq"]["N"]))

    def get_paginator(self, name: str):
        assert name == "query"
        outer = self

        class _Pager:
            def paginate(self, **kw):
                index = kw.get("IndexName")
                values = kw["ExpressionAttributeValues"]
                if index == "project-type-index":
                    outer._count("project-type-index")
                    pid = values[":pid"]["S"]
                    if outer.fail_project == pid:
                        raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow down"}}, "Query")
                    rows = [it for (p, _r), it in sorted(outer.items.items()) if p == pid]
                    for start in range(0, max(len(rows), 1), outer.page_size):
                        yield {"Items": rows[start : start + outer.page_size]}
                    return
                if index == "project-updated-index":
                    outer._count("project-updated-index")
                    pid, since = values[":pid"]["S"], values[":since"]["S"]
                    rows = [d for d in outer.docs.values() if d["project_id"]["S"] == pid and d["updated_at"]["S"] > since]
                    yield {"Items": rows}
                    return
                raise AssertionError(f"unexpected paginator index {index}")

        return _Pager()

    def query(self, **kw):
        assert kw["IndexName"] == "version-seq-index"
        self._count("version-seq-index")
        if self.fail_version_index:
            raise ClientError({"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "x"}}, "Query")
        values = kw["ExpressionAttributeValues"]
        since = int(values[":since"]["N"]) if ":since" in values else -1
        rows = [r for r in self._index_rows() if int(r["version_seq"]["N"]) > since]
        if not kw.get("ScanIndexForward", True):
            rows = list(reversed(rows))
        limit = kw.get("Limit")
        page = rows[:limit] if limit else rows
        out: Dict[str, Any] = {"Items": page}
        if limit and len(rows) > limit:
            out["LastEvaluatedKey"] = {"k": {"S": "more"}}
        return out

    def batch_get_item(self, **kw):
        self._count("batch_get_item")
        keys = kw["RequestItems"][TRACKER]["Keys"]
        got = []
        for k in keys:
            item = self.items.get((k["project_id"]["S"], k["record_id"]["S"]))
            if item is not None:
                got.append(item)
        return {"Responses": {TRACKER: got}}

    def scan(self, **kw):
        assert kw["TableName"] == DOCS
        self._count("documents-scan")
        rows = list(self.docs.values())
        rows.append({"document_id": _s("audit#DOC-1#2026-12-25T00:00:00Z#x"), "version_seq": _n(7)})  # bookkeeping
        rows.append({"document_id": _s("__COUNTER__VERSION_SEQ__"), "record_type": _s("counter")})
        return {"Items": rows}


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
    monkeypatch.setattr(fq, "_get_active_projects", lambda: projects)
    monkeypatch.setenv("FEED_CORPUS_INCREMENTAL", "on")
    monkeypatch.setattr(fq, "_corpus_state", None)
    monkeypatch.setattr(fq, "_corpus_cache_entries", None)
    monkeypatch.setattr(fq, "_document_cache_items", None)
    return types.SimpleNamespace(fake=fake, clock=clock, projects=projects)


def _full_reference(world) -> List[Dict[str, Any]]:
    """The corpus as the unchanged full path builds it, on the same table state, sorted by record_key."""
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
    f.put("enceladus", "task", "ENC-TSK-1", title="first")
    f.put("enceladus", "task", "ENC-TSK-2", parent="ENC-TSK-1")
    f.put("enceladus", "issue", "ENC-ISS-1", severity="high")
    f.put("enceladus", "feature", "ENC-FTR-1")
    f.put("enceladus", "plan", "ENC-PLN-1")
    f.put("enceladus", "lesson", "ENC-LSN-1")
    f.put("harrison", "task", "HFY-TSK-1")
    f.put_doc("enceladus", "DOC-A")
    f.put_doc("harrison", "DOC-B")


# ---------------------------------------------------------------------------------------------------------------
# The correctness test
# ---------------------------------------------------------------------------------------------------------------


def test_refreshed_corpus_equals_full_build_through_a_mixed_history(world):
    f, clock = world.fake, world.clock
    _seed(world)
    first = fq._get_corpus_entries()
    assert sorted(first, key=lambda e: e["record_key"]) == _full_reference(world)
    assert fq._corpus_state is not None and fq._corpus_state.incomplete == []

    # create
    f.put("enceladus", "task", "ENC-TSK-3", title="created later")
    f.put_doc("enceladus", "DOC-C")
    _assert_same(world)
    # change
    f.put("enceladus", "task", "ENC-TSK-1", title="changed", status="in-progress")
    _assert_same(world)
    # close (recent: stays in the corpus)
    f.put("enceladus", "task", "ENC-TSK-2", status="closed")
    _assert_same(world)
    # reopen
    f.put("enceladus", "task", "ENC-TSK-2", status="open")
    _assert_same(world)
    # project move: the record leaves one project (tombstone) and appears in the other
    f.delete("enceladus", "task", "ENC-TSK-3")
    f.put("harrison", "task", "ENC-TSK-3", title="created later")
    _assert_same(world)
    # soft delete of a document (status archived) and of another (status deleted)
    f.put_doc("enceladus", "DOC-A", status="archived")
    f.put_doc("harrison", "DOC-B", status="deleted")
    _assert_same(world)
    # hard delete of a document and of a tracker record (a tombstone row each)
    f.delete_doc("enceladus", "DOC-C")
    f.delete("enceladus", "issue", "ENC-ISS-1")
    _assert_same(world)
    # a document written again after being archived
    f.put_doc("enceladus", "DOC-A", status="active", title="back")
    _assert_same(world)
    # age-out: a closed record that passes the 365-day cutoff without being written leaves the corpus
    f.put("enceladus", "feature", "ENC-FTR-9", status="closed")
    _assert_same(world)
    assert any(e["record_id"] == "ENC-FTR-9" for e in fq._get_corpus_entries())
    clock.advance(days=366)
    got = _incremental(world)
    # the other records are untouched by time; only the closed one aged out
    want = _full_reference(world)
    assert got == want, _diff(got, want)
    assert not any(e["record_id"] == "ENC-FTR-9" for e in got)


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
    # the overlap re-reads the old tombstone row on the next refresh; it must not delete the newer record
    got = _incremental(world)
    assert "ENC-TSK-2" in {e["record_id"] for e in got}
    assert got == _full_reference(world)


# ---------------------------------------------------------------------------------------------------------------
# What a refresh costs
# ---------------------------------------------------------------------------------------------------------------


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
    # nothing changed: the overlap rows are already held at their version, so there is no read of records at all
    f.calls.clear()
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


# ---------------------------------------------------------------------------------------------------------------
# ENC-ISS-732: a failed read is kept, reported, never dropped silently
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
    # the answer says so
    body = _corpus_body()
    assert body["incomplete"] is True and body["incomplete_projects"] == ["harrison"]
    # recovered: the next request after the retry delay reads that project again and the flag is gone
    f.fail_project = None
    monkeypatch.setattr(fq, "_FULL_REBUILD_MAX_AGE_S", 21600.0)
    f.put("harrison", "task", "HFY-TSK-2")
    world.clock.advance(seconds=6)
    got = fq._get_corpus_entries()
    assert fq._corpus_incomplete() == []
    assert "incomplete" not in _corpus_body()
    assert got == _full_reference(world)


def test_a_project_that_fails_on_the_very_first_build_is_flagged_not_hidden(world):
    f = world.fake
    _seed(world)
    f.fail_project = "enceladus"
    got = fq._get_corpus_entries()
    assert fq._corpus_incomplete() == ["enceladus"]
    assert not any(e["project_id"] == "enceladus" and e["source"] == "tracker" for e in got)
    assert any(e["project_id"] == "harrison" for e in got)
    assert _corpus_body()["incomplete_projects"] == ["enceladus"]
    f.fail_project = None
    world.clock.advance(seconds=6)
    got = fq._get_corpus_entries()
    assert fq._corpus_incomplete() == []
    assert got == _full_reference(world)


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


def test_a_project_read_that_runs_out_of_time_is_a_failure_not_a_partial_project(world, monkeypatch):
    f = world.fake
    _seed(world)
    f.page_size = 1  # several pages, so the budget check between pages runs
    real_pages = f.get_paginator

    class _Slow:
        def paginate(self, **kw):
            for page in real_pages("query").paginate(**kw):
                world.clock.advance(seconds=fq._CORPUS_READ_BUDGET_S + 1)  # each page "takes" longer than the budget
                yield page

    monkeypatch.setattr(f, "get_paginator", lambda name: _Slow())
    fq._get_corpus_entries()
    assert fq._corpus_incomplete() == ["documents", "enceladus", "harrison"]  # the documents scan is out of time too: one shared clock


def test_the_worst_case_of_a_build_fits_inside_the_function_and_the_gateway_limit():
    # budget for reads + one call in flight (read timeout 5 s, connect 3 s) must stay under the gateway's ~30 s
    # (the slowest request seen on production was 29.0 s) and far under the function's 60 s limit
    assert fq._CORPUS_READ_BUDGET_S + 5 + 3 < 30
    config = fq._get_ddb_corpus.__doc__ or ""
    assert "budget" in config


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


def _corpus_body() -> Dict[str, Any]:
    import json

    response = fq._handle_corpus({"limit": "500"})
    assert response["statusCode"] == 200
    return json.loads(response["body"])
