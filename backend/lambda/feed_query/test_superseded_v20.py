"""ENC-TSK-V20: a superseded task leaves the feed as superseded (it went out as open), and the plan-scoped read says when."""

from __future__ import annotations

import pytest

import test_plan_scope_post_t46 as t46
import test_plan_scope_t05 as t05

feed_query = t05.feed_query
corpus = feed_query.feed_corpus
world = t46.world
_auth = t46._auth
no_scan = t46.no_scan

AT = "2026-12-24T22:17:19Z"


def _items():
    return [
        t05._plan_item("ENC-PLN-002", "2026-11-01T00:00:00Z", ["ENC-TSK-B", "ENC-TSK-C"], superseded_at=AT),
        t05._task_item("ENC-TSK-B", status="superseded", superseded_at=AT),
        t05._task_item("ENC-TSK-C", status="closed"),
    ]


def _attrs(rows):
    return {r["record_id"]: r["attrs"] for r in rows}


def test_post_and_get_plan_scope_rows_carry_the_status_and_the_time(world, no_scan):
    world(_items())
    posted = _attrs(t46._ok(t46._post({"ids": ["ENC-PLN-002", "ENC-TSK-B", "ENC-TSK-C"]}))["items"])
    assert (posted["ENC-TSK-B"]["status"], posted["ENC-TSK-B"]["superseded_at"]) == ("superseded", AT)
    assert posted["ENC-TSK-C"]["status"] == "closed" and "superseded_at" not in posted["ENC-TSK-C"]
    assert "superseded_at" not in posted["ENC-PLN-002"]  # task rows only


def test_get_plan_scope_rows_carry_the_same(world):
    world(_items())
    got = _attrs(t05._body(t05._call())["items"])
    assert (got["ENC-TSK-B"]["status"], got["ENC-TSK-B"]["superseded_at"]) == ("superseded", AT)


def test_corpus_rows_carry_the_status_and_not_the_time(world):
    world(_items())
    rows = _attrs(r for r in feed_query._get_corpus_entries() if r.get("source") == "tracker")
    assert rows["ENC-TSK-B"]["status"] == "superseded" and "superseded_at" not in rows["ENC-TSK-B"]


def test_delta_and_incremental_corpus_rows_carry_the_status_and_not_the_time():
    assert "status" in feed_query._CORPUS_RECORD_ATTRS and "superseded_at" not in feed_query._CORPUS_RECORD_ATTRS
    attrs = feed_query._delta_corpus_entry(_items()[1], "enceladus")["attrs"]
    assert attrs["status"] == "superseded" and "superseded_at" not in attrs


def test_the_shared_transform_keeps_the_status_and_an_unknown_one_is_still_open():
    out = feed_query._transform_task_from_ddb(_items()[1], "enceladus")
    assert out["status"] == "superseded" and "superseded_at" not in out
    assert feed_query._transform_task_from_ddb(t05._task_item("ENC-TSK-Z", status="nonsense"), "enceladus")["status"] == "open"


def test_a_superseded_issue_keeps_its_status_too():
    """tracker_mutation supersedes tasks and issues (_SUPERSEDABLE_TYPES), no other type."""
    item = {**t05._issue_item("ENC-ISS-A", "ENC-TSK-B"), "status": {"S": "superseded"}}
    assert feed_query._transform_issue_from_ddb(item, "enceladus")["status"] == "superseded"
    assert feed_query._delta_corpus_entry(item, "enceladus")["attrs"]["status"] == "superseded"


@pytest.mark.parametrize("bad", [None, "", "  ", 7])
def test_a_missing_or_malformed_time_is_left_out(bad):
    assert "superseded_at" not in corpus.lens_attrs("task", "T-1", {"superseded_at": bad}, "plan")
