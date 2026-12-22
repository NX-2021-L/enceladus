"""ENC-TSK-T55 (io, 2026-12-22, "fix tooltips now"): plan-scope task rows carry checkout_count and transition_type.

The Plans tooltip prints a Checkouts line and an Arc line. Both values are on the task record the plan-scope read
already loads through BatchGetItem, so they cost no read. They ride TASK rows at plan scope only, each only when the
record carries it; corpus and delta rows never carry them (D-26 / D-30 seed size).
"""

from __future__ import annotations

import json

import pytest

import test_plan_scope_post_t46 as t46
import test_plan_scope_t05 as t05

feed_query = t05.feed_query
corpus = feed_query.feed_corpus
_task_item = t05._task_item
_plan_item = t05._plan_item

FACTS = corpus.PLAN_SCOPE_TASK_FACT_ATTRS

world = t46.world
no_scan = t46.no_scan
_auth = t46._auth


def _n(value):
    return {"N": str(value)}


def _items():
    return [
        _plan_item("ENC-PLN-002", "2026-11-01T00:00:00Z", ["ENC-TSK-B", "ENC-TSK-C", "ENC-TSK-D"],
                   transition_type="no_code", checkout_count=_n(2)),
        _task_item("ENC-TSK-B", transition_type="github_pr_deploy", checkout_count=_n(3),
                   first_checked_out_at="2026-11-02T00:00:00Z"),
        _task_item("ENC-TSK-C", transition_type="no_code", checkout_count=_n(0)),
        _task_item("ENC-TSK-D"),  # never checked out, no arc recorded
    ]


def _rows(body):
    return {r["record_id"]: r for r in body["items"]}


# --- lens_attrs -------------------------------------------------------------------------------------------------------


def test_plan_scope_task_rows_carry_both_facts_when_present():
    out = corpus.lens_attrs("task", "T-1", {"checkout_count": 3, "transition_type": " github_pr_deploy "}, "plan")
    assert out == {"checkout_count": 3, "transition_type": "github_pr_deploy"}


def test_a_zero_count_is_a_value_and_an_absent_or_malformed_one_is_not():
    assert corpus.lens_attrs("task", "T-1", {"checkout_count": 0}, "plan") == {"checkout_count": 0}
    for bad in (None, "3", -1, True, 2.5):
        assert "checkout_count" not in corpus.lens_attrs("task", "T-1", {"checkout_count": bad}, "plan"), bad
    for bad in (None, "", "   ", 7):
        assert "transition_type" not in corpus.lens_attrs("task", "T-1", {"transition_type": bad}, "plan"), bad


def test_corpus_scope_and_other_row_types_never_carry_them():
    record = {"checkout_count": 3, "transition_type": "github_pr_deploy", "parent": "P"}
    for record_type in ("task", "plan", "issue", "feature", "lesson"):
        assert not set(FACTS) & set(corpus.lens_attrs(record_type, "X-1", record)), record_type
    for record_type in ("plan", "issue", "feature", "lesson"):
        assert not set(FACTS) & set(corpus.lens_attrs(record_type, "X-1", record, "plan")), record_type


# --- the routes, end to end -------------------------------------------------------------------------------------------


def test_post_rows_carry_the_facts_with_no_extra_reads(world, no_scan):
    fake = world(_items())
    ids = ["ENC-PLN-002", "ENC-TSK-B", "ENC-TSK-C", "ENC-TSK-D"]
    rows = _rows(t46._ok(t46._post({"ids": ids})))
    assert rows["ENC-TSK-B"]["attrs"]["checkout_count"] == 3
    assert rows["ENC-TSK-B"]["attrs"]["transition_type"] == "github_pr_deploy"
    assert rows["ENC-TSK-C"]["attrs"]["checkout_count"] == 0
    assert rows["ENC-TSK-C"]["attrs"]["transition_type"] == "no_code"
    assert not set(FACTS) & set(rows["ENC-TSK-D"]["attrs"])  # absent stays absent: no invented 0
    assert not set(FACTS) & set(rows["ENC-PLN-002"]["attrs"])  # plan rows do not carry them
    # One key per id, read once: the facts come off the items the route already loads.
    assert sorted(fake.batch_get_keys) == sorted(
        ["plan#ENC-PLN-002", "task#ENC-TSK-B", "task#ENC-TSK-C", "task#ENC-TSK-D"]
    )
    assert fake.paginations == 0


def test_get_rows_carry_the_same_facts(world):
    world(_items())
    rows = _rows(t05._body(t05._call()))
    assert rows["ENC-TSK-B"]["attrs"]["checkout_count"] == 3
    assert rows["ENC-TSK-B"]["attrs"]["transition_type"] == "github_pr_deploy"
    assert not set(FACTS) & set(rows["ENC-TSK-D"]["attrs"])


def test_corpus_rows_still_do_not_carry_them(world):
    world(_items())
    for row in feed_query._get_corpus_entries():
        if row.get("source") == "tracker":
            assert not set(FACTS) & set(row["attrs"]), row["record_id"]


def test_delta_rows_still_do_not_carry_them():
    task = feed_query._delta_corpus_entry(_items()[1], "enceladus")
    assert not set(FACTS) & set(task["attrs"])


def test_the_shared_task_transform_still_does_not_carry_checkout_count():
    out = feed_query._transform_task_from_ddb(_items()[1], "enceladus")
    assert "checkout_count" not in out


@pytest.mark.parametrize("raw", [{"S": "3"}, {"NULL": True}])
def test_a_non_numeric_stored_count_is_left_out(raw):
    transformed: dict = {}
    feed_query._plan_scope_overlay(_task_item("ENC-TSK-Z", checkout_count=raw), transformed)
    assert "checkout_count" not in transformed
    assert json.dumps(transformed)  # stays serialisable
