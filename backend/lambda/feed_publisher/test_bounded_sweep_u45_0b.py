"""ENC-TSK-U45-0B (ENC-ISS-990): the sweep handles one project at a time, keeps its progress when it
dies, and reads only what changed. Reuses the moto environment of test_incremental_r41."""

from __future__ import annotations

import errno
import json
import logging
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import feed_utils
from test_incremental_r41 import (  # noqa: F401 - env is a fixture
    PROJECT, _dirty, _mark, _put, _rec, _sweep, _tracker_item, env, fp,
)


def _doc(doc_id, updated_at, title="d"):
    return {
        "document_id": {"S": doc_id}, "project_id": {"S": PROJECT}, "updated_at": {"S": updated_at},
        "title": {"S": title},
    }


def _docs_env(docs, asked):
    def query(project, position, table, region):
        asked.append(position)
        return sorted(
            (d for d in docs if d["updated_at"]["S"] >= position), key=lambda d: d["updated_at"]["S"], reverse=True,
        )

    return patch.object(fp, "query_documents_since", side_effect=query)


def _read_line(caplog):
    return [r.getMessage() for r in caplog.records if "sweep read tracker_records=" in r.getMessage()][-1]


def test_a_run_after_a_small_change_reads_only_the_changed_records(env, caplog):
    docs = [_doc(f"DOC-{i}", f"2026-01-0{i}T00:00:00Z") for i in range(1, 6)]
    asked = []
    with tempfile.TemporaryDirectory() as tmp, _docs_env(docs, asked), caplog.at_level(logging.INFO):
        _put(env, *[_tracker_item(f"task#{i:03d}") for i in range(20)])
        _mark(env, _rec("task#000"))
        env.clock.advance(60)
        _sweep(env, tmp)
        assert "tracker_records=20 documents=5" in _read_line(caplog)
        _put(env, _tracker_item("task#003", "changed"))
        _mark(env, _rec("task#003"))
        env.clock.advance(60)
        docs.append(_doc("DOC-6", "2026-01-06T00:00:00Z"))
        _sweep(env, tmp)
    line = _read_line(caplog)
    # one tracker record; the newest document already held (inside the overlap) and the new one
    assert "tracker_records=1 documents=2 " in line and "incremental_projects=1" in line
    assert asked == ["", "2026-01-04T23:55:00Z"]
    assert len(env.published[-1]) == 20


def test_a_run_that_dies_later_keeps_the_projects_it_finished(env):
    with tempfile.TemporaryDirectory() as tmp:
        _put(env, _tracker_item("task#A"))
        _mark(env, _rec("task#A"))
        env.clock.advance(60)
        try:
            _sweep(env, tmp, gen_error=MemoryError("out of memory"))
        except MemoryError:
            pass
        env.clock.advance(3600)
        with patch.object(fp, "iter_project_items", side_effect=AssertionError("must not re-read")):
            out = _sweep(env, tmp)
    assert out["cleared"] == [PROJECT]


def test_documents_keep_newest_first_order_and_survive_a_reuse(env):
    docs = [_doc("DOC-1", "2026-01-01T00:00:00Z"), _doc("DOC-2", "2026-01-02T00:00:00Z")]
    ctx = fp.SweepContext(True)
    entry = SimpleNamespace(name=PROJECT)
    with _docs_env(docs, []):
        first = fp._build_project_documents(entry, ctx)
        docs[0] = _doc("DOC-1", "2026-01-03T00:00:00Z", "edited")
        second = fp._build_project_documents(entry, ctx)
    assert [d["document_id"] for d in first] == ["DOC-2", "DOC-1"]
    assert [d["document_id"] for d in second] == ["DOC-1", "DOC-2"] and second[0]["title"] == "edited"


def test_superseded_is_not_published_as_open():
    assert feed_utils._transform_task({"id": "A", "status": "superseded"}, "p")["status"] == "superseded"
    assert feed_utils._transform_issue({"id": "B", "status": "superseded"}, "p")["status"] == "superseded"


def test_piecewise_writers_produce_the_same_bytes_as_one_call(tmp_path):
    records = [{"b": 2, "a": "é\n", "nested": {"l": [1, {"z": None}]}}, {"a": "x"}]
    for payload in ({"version": "1", "generated_at": "t", "tasks": records, "project_id": "p"}, {"tasks": []}, records):
        feed_utils.write_json(tmp_path / "m.json", payload, minify=True)
        assert (tmp_path / "m.json").read_text() == feed_utils.dumps_minified(payload)
    for value in (records, []):
        with open(tmp_path / "i.json", "wb") as fh:
            feed_utils._write_indented_list(fh, value)
        assert (tmp_path / "i.json").read_bytes() == json.dumps(value, indent=2, sort_keys=True).encode("utf-8")


def _disk_full(*args, **kwargs):
    raise OSError(errno.ENOSPC, "No space left on device")


@pytest.mark.parametrize("target", [
    "pickle.dump", "generate_documents_feed", "_generate_deploy_pending_feed", "generate_reference_docs_from_s3",
])
def test_a_full_tmp_stops_the_run_before_anything_is_published(env, caplog, target):
    holder, name = (fp.pickle, "dump") if target == "pickle.dump" else (fp, target)
    with tempfile.TemporaryDirectory() as tmp, caplog.at_level(logging.ERROR):
        _put(env, _tracker_item("task#A"))
        _mark(env, _rec("task#A"))
        env.clock.advance(60)
        with patch.object(holder, name, side_effect=_disk_full), pytest.raises(OSError), \
                patch.object(fp, "FEED_S3_PUBLISH_ENABLED", True), \
                patch.object(fp, "publish_mobile_feeds_to_s3") as publish:
            _sweep(env, tmp)
    publish.assert_not_called()
    assert _dirty(env)
    assert any("/tmp is full" in r.getMessage() for r in caplog.records)
