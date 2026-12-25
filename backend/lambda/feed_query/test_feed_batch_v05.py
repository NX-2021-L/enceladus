"""ENC-TSK-V05: /feed/tasks.json from the held corpus state, and several corpus questions in one request.

Uses the in-memory table fake of test_corpus_incremental_v04 (same fixture, same function module)."""

from __future__ import annotations

import json
import os
from typing import Any, Dict

import pytest

from test_corpus_incremental_v04 import _s, _seed, fq, world  # noqa: F401  (world is a fixture)


def _strip(body: Dict[str, Any], *keys: str) -> Dict[str, Any]:
    return {k: v for k, v in body.items() if k not in keys}


def _snapshot(flag: str) -> Dict[str, Any]:
    os.environ["FEED_CORPUS_INCREMENTAL"] = flag
    try:
        response = fq._handle_snapshot()
    finally:
        os.environ["FEED_CORPUS_INCREMENTAL"] = "on"
    return {"status": response["statusCode"], "body": json.loads(response["body"])}


def _fill(world) -> None:
    """More than the old caps (100 tasks, 10 of every other type per project), distinct dates, and the awkward rows."""
    f, clock = world.fake, world.clock
    _seed(world)
    for n in range(130):
        clock.advance(seconds=1)
        f.put("enceladus", "task", f"ENC-TSK-{n:04d}", title=f"task {n}")
    for n in range(14):
        clock.advance(seconds=1)
        f.put("enceladus", "issue", f"ENC-ISS-{n:03d}", severity="low")
        f.put("harrison", "feature", f"HFY-FTR-{n:03d}")
    clock.advance(seconds=1)
    f.put("harrison", "lesson", "HFY-LSN-1")
    f.put("harrison", "plan", "HFY-PLN-1")
    # defaults: no priority, no status, no title at all
    f.put("enceladus", "task", "ENC-TSK-BARE")
    bare = f.items[("enceladus", "task#ENC-TSK-BARE")]
    for attr in ("priority", "status", "title"):
        bare.pop(attr, None)
    # closed long ago (age cut-off) and recently closed
    clock.advance(seconds=1)
    f.put("enceladus", "task", "ENC-TSK-OLDCLOSED", status="closed")
    f.items[("enceladus", "task#ENC-TSK-OLDCLOSED")]["updated_at"] = _s("2020-01-01T00:00:00Z")
    f.put("enceladus", "task", "ENC-TSK-NEWCLOSED", status="closed")
    # a record without an item_id, old enough to sit outside every cap
    f.put("enceladus", "task", "ENC-TSK-NOID")
    noid = f.items[("enceladus", "task#ENC-TSK-NOID")]
    noid.pop("item_id", None)
    noid["updated_at"] = _s("2021-01-01T00:00:00Z")
    # a document: never in tasks.json
    f.put_doc("enceladus", "DOC-SNAP")


def test_tasks_json_from_the_held_state_has_the_bytes_of_the_old_path(world):
    _fill(world)
    old = _snapshot("off")
    assert old["status"] == 200 and old["body"]["feed_source"] == "ddb_fanout"
    new = _snapshot("on")
    assert new["status"] == 200 and new["body"]["feed_source"] == "corpus_state"
    assert len(old["body"]["tasks"]) > 100  # the caps were really exercised
    assert _strip(new["body"], "generated_at", "feed_source") == _strip(old["body"], "generated_at", "feed_source")
    rows = new["body"]["tasks"]
    assert not any(r["item_id"].startswith("DOC-") for r in rows)  # documents are not in it
    bare = next(r for r in rows if r["item_id"] == "ENC-TSK-BARE")
    assert bare["status"] == "open" and bare["title"] == "ENC-TSK-BARE"  # the defaults of the old rows
    assert list(new["body"]) == list(old["body"])  # same keys in the same order
    # types in the old order, ids ordered inside a type
    order = [r["record_type"] for r in rows]
    assert order == sorted(order, key=["task", "issue", "feature", "lesson", "plan"].index)


def test_tasks_json_follows_changes_within_a_refresh(world):
    _fill(world)
    _snapshot("on")
    world.fake.put("enceladus", "task", "ENC-TSK-9999", title="new")
    world.clock.advance(seconds=31)
    new = _snapshot("on")
    old = _snapshot("off")
    assert _strip(new["body"], "generated_at", "feed_source") == _strip(old["body"], "generated_at", "feed_source")
    assert any(r["item_id"] == "ENC-TSK-9999" for r in new["body"]["tasks"])


def test_tasks_json_a_failed_build_is_the_same_500_and_never_a_shorter_list(world):
    _seed(world)
    world.fake.fail_project = "enceladus"
    new = _snapshot("on")
    assert new["status"] == 500
    assert new["body"]["error"] == "Failed to query snapshot. Please try again."
    # with a last good corpus, a failed refresh says so
    world.fake.fail_project = None
    ok = _snapshot("on")
    assert ok["status"] == 200 and "incomplete" not in ok["body"]
    world.fake.fail_version_index = True
    world.clock.advance(seconds=31)
    said = _snapshot("on")
    assert said["status"] == 200 and said["body"]["incomplete"] is True and said["body"]["incomplete_projects"] == ["*"]
    assert len(said["body"]["tasks"]) == len(ok["body"]["tasks"])


def test_tasks_json_with_the_switch_off_is_the_old_path_and_reads_the_table(world):
    _seed(world)
    f = world.fake
    _snapshot("off")
    assert f.calls.get("project-type-index", 0) >= 1
    assert fq._corpus_state is None


# ---------------------------------------------------------------------------------------------------------------
# several corpus questions in one request
# ---------------------------------------------------------------------------------------------------------------

HOME_LIKE = [
    {"name": "latest_tasks", "limit": 1, "record_type": "task"},
    {"name": "latest_issues", "limit": 1, "record_type": "issue"},
    {"name": "latest_features", "limit": 1, "record_type": "feature"},
    {"name": "latest_plans", "limit": 1, "record_type": ["plan"]},
    {"name": "p0p1", "limit": 1, "priority": ["P0", "P1"], "status": "open,in-progress"},
    {"name": "page", "limit": 5, "sort": "updated_at_desc"},
    {"name": "search", "limit": 3, "q": "title"},
    {"name": "project", "limit": 3, "project_id": "harrison"},
    {"name": "docs", "limit": 2, "record_type": "document"},
]


def _single(spec: Dict[str, Any]) -> Dict[str, Any]:
    qs = {}
    for k, v in spec.items():
        if k == "name":
            continue
        qs[k] = ",".join(v) if isinstance(v, list) else str(v)
    response = fq._handle_corpus(qs)
    return {"status": response["statusCode"], "body": _strip(json.loads(response["body"]), "generated_at")}


def _batch(specs) -> Dict[str, Any]:
    response = fq._handle_corpus({"queries": json.dumps(specs)})
    return {"status": response["statusCode"], "body": json.loads(response["body"])}


def test_every_query_of_a_batch_is_answered_as_a_request_of_its_own(world):
    _fill(world)
    answer = _batch(HOME_LIKE)
    assert answer["status"] == 200 and answer["body"]["success"] is True
    assert [r["name"] for r in answer["body"]["results"]] == [s["name"] for s in HOME_LIKE]
    for spec, result in zip(HOME_LIKE, answer["body"]["results"]):
        alone = _single(spec)
        assert result["status"] == alone["status"] == 200
        assert _strip(result["body"], "generated_at") == alone["body"], spec["name"]
    assert answer["body"]["results"][0]["body"]["items"] or answer["body"]["results"][0]["body"].get("entries") is not None


def test_a_batch_builds_the_corpus_once(world, caplog):
    import logging

    _fill(world)
    f = world.fake
    with caplog.at_level(logging.INFO):
        _batch(HOME_LIKE)
    builds = [r for r in caplog.records if "feed corpus full build" in r.getMessage()]
    assert len(builds) == 1  # nine questions, one build
    reads = dict(f.calls)
    _batch(HOME_LIKE)  # within the TTL: nothing is read at all
    assert f.calls == reads


def test_an_invalid_query_inside_a_batch_gets_the_same_400_as_alone(world):
    _seed(world)
    specs = [{"name": "ok", "limit": 2}, {"name": "badsort", "sort": "nope"}, {"name": "badcursor", "cursor": "xxxx"}]
    answer = _batch(specs)
    assert answer["status"] == 200
    ok, badsort, badcursor = answer["body"]["results"]
    assert ok["status"] == 200
    for result, spec in ((badsort, specs[1]), (badcursor, specs[2])):
        alone = _single(spec)
        assert result["status"] == alone["status"] == 400
        assert result["body"] == alone["body"]


def test_a_cursor_from_one_answer_works_in_a_batch(world):
    _fill(world)
    first = _single({"name": "a", "limit": 3})
    cursor = first["body"]["next_cursor"]
    assert cursor
    answer = _batch([{"name": "next", "limit": 3, "cursor": cursor}])
    alone = _single({"name": "next", "limit": 3, "cursor": cursor})
    assert _strip(answer["body"]["results"][0]["body"], "generated_at") == alone["body"]


@pytest.mark.parametrize(
    "queries",
    [
        "not json",
        "[]",
        '{"name": "x"}',
        json.dumps([{"limit": 1}]),  # no name
        json.dumps([{"name": "a"}, {"name": "a"}]),  # duplicate
        json.dumps([{"name": "a", "bogus": 1}]),  # unknown parameter
        json.dumps(["a"]),  # not an object
        json.dumps([{"name": "x" * 65}]),
        json.dumps([{"name": f"q{i}"} for i in range(13)]),  # over the limit of 12
        "",
    ],
)
def test_a_malformed_batch_is_a_400_and_reads_nothing(world, queries):
    _seed(world)
    response = fq._handle_corpus({"queries": queries})
    assert response["statusCode"] == 400
    assert world.fake.calls == {}  # no table was read for a refused request


def test_twelve_queries_are_allowed_thirteen_are_not(world):
    _seed(world)
    assert fq._handle_corpus({"queries": json.dumps([{"name": f"q{i}", "limit": 1} for i in range(12)])})["statusCode"] == 200
    assert fq._handle_corpus({"queries": json.dumps([{"name": f"q{i}", "limit": 1} for i in range(13)])})["statusCode"] == 400


def test_without_the_parameter_the_answer_is_byte_for_byte_the_old_one(world):
    _fill(world)
    for qs in ({}, {"limit": "7", "record_type": "task"}, {"sort": "updated_at_asc", "limit": "3"}, {"sort": "nope"}):
        via_route = fq._handle_corpus(dict(qs))
        direct = fq._corpus_single(dict(qs))
        assert via_route["statusCode"] == direct["statusCode"]
        assert via_route["headers"] == direct["headers"]
        a = json.loads(via_route["body"])
        b = json.loads(direct["body"])
        assert _strip(a, "generated_at") == _strip(b, "generated_at")
        assert "results" not in a


def test_a_failed_first_build_is_one_500_for_the_whole_batch(world):
    _seed(world)
    world.fake.fail_project = "enceladus"
    response = fq._handle_corpus({"queries": json.dumps([{"name": "a", "limit": 1}, {"name": "b", "limit": 1}])})
    assert response["statusCode"] == 500
    assert json.loads(response["body"])["error"] == "Failed to query feed corpus. Please try again."


def test_an_incomplete_corpus_is_said_in_every_query_of_the_batch(world):
    _seed(world)
    fq._get_corpus_entries()
    world.fake.fail_version_index = True
    world.clock.advance(seconds=31)
    answer = _batch([{"name": "a", "limit": 1}, {"name": "b", "limit": 2}])
    for result in answer["body"]["results"]:
        assert result["body"]["incomplete"] is True and result["body"]["incomplete_projects"] == ["*"]


def test_tasks_json_keeps_the_same_records_at_a_cap_when_dates_are_equal(world):
    """120 tasks with one and the same updated_at (a bulk import) against a cap of 100, and an index that returns equal keys
    in an order that is not the id order: the old path keeps the first 100 as read, the held state keeps the same 100."""
    f = world.fake
    _seed(world)
    f.reverse_index = True
    for n in range(120):
        f.put("enceladus", "task", f"ENC-TSK-T{n:03d}")  # the fake clock does not move: the same updated_at
    old = _snapshot("off")
    new = _snapshot("on")
    assert _strip(new["body"], "generated_at", "feed_source") == _strip(old["body"], "generated_at", "feed_source")
    kept = {r["item_id"] for r in new["body"]["tasks"] if r["item_id"].startswith("ENC-TSK-T")}
    assert len(kept) == 100 - 1 or len(kept) == 100  # ENC-TSK-1 and -2 of the seed share the project's cap of 100


def test_request_budget_default_covers_nine_cold_builds():
    """ENC-TSK-V07: nine cold builds of about 6,000 read units on one key at 3,000 units a second need 18 s of partition
    time; the budget must cover that with a margin and the worst-case rule (budget + connect + read + 3 s of CPU < 30 s,
    test_the_worst_case_of_a_request_fits_inside_the_function_and_the_gateway_limit) must still hold."""
    assert fq._REQUEST_BUDGET_S == 20.0
    assert fq._REQUEST_BUDGET_S >= 9 * 6000 / 3000.0 + 2
    assert fq._REQUEST_BUDGET_S + fq._CONNECT_TIMEOUT_S + fq._READ_TIMEOUT_S + 3 < 30.0
