"""ENC-TSK-T46 (ENC-ISS-933, DOC-AE30A50B5D31 section 9): plan corpus rows carry created_at, and POST /feed/plan-scope.

Two properties:

  D-1a  A PLAN row carries created_at on the corpus and the delta (io's Q-1 ruling narrows D-26 for plans only), so the
        Plans page orders its device copy with no read. Task, issue, feature, lesson and document rows are unchanged.
  D-2   POST /api/v1/feed/plan-scope {ids} returns the GET route's rows for exactly the ids named, through
        _hydrate_records_via_batch_get and build_tracker_entries_from_records at LENS_SCOPE_PLAN. It never builds the
        task->parent index and never loads the tracker: that load is what made GET take 15 to 21 s on a cold cache.

The fake tracker and the module under test come from test_plan_scope_t05 so both files exercise one module instance.
"""

from __future__ import annotations

import base64
import json

import pytest

import test_plan_scope_t05 as t05

feed_query = t05.feed_query
corpus = feed_query.feed_corpus
STAMPS = t05.STAMPS
_task_item = t05._task_item
_plan_item = t05._plan_item
_issue_item = t05._issue_item

PROJECTS = [
    {"project_id": "enceladus", "prefix": "ENC"},
    {"project_id": "devops", "prefix": "DVP"},
]


@pytest.fixture(autouse=True)
def _auth(monkeypatch):
    monkeypatch.setattr(feed_query, "_verify_token", lambda _t: {"sub": "u-1"})


@pytest.fixture
def world(monkeypatch):
    """A fake tracker, and tripwires on every path the POST must not take."""

    def load(items, projects=PROJECTS):
        fake = t05._FakeDDB(items)
        monkeypatch.setattr(feed_query, "_get_ddb", lambda: fake)
        monkeypatch.setattr(feed_query, "_get_active_projects", lambda: [dict(p) for p in projects])
        monkeypatch.setattr(feed_query, "_corpus_cache_entries", None)
        monkeypatch.setattr(feed_query, "_corpus_cache_at", 0.0)
        monkeypatch.setattr(feed_query, "_document_cache_items", None)
        monkeypatch.setattr(feed_query, "_task_parent_cache", None)
        monkeypatch.setattr(feed_query, "_task_parent_cache_at", 0.0)
        return fake

    return load


@pytest.fixture
def no_scan(monkeypatch):
    """Fail the test if the POST touches the parent index, the plan query or a tracker load."""

    def boom(*_a, **_k):
        raise AssertionError("POST /feed/plan-scope must not take this path")

    monkeypatch.setattr(feed_query, "_get_task_parent_index", boom)
    monkeypatch.setattr(feed_query, "_query_corpus_tracker_records", boom)
    monkeypatch.setattr(feed_query, "_query_plan_records", boom)


def _post(body, authed=True, raw=None, b64=False, path="/api/v1/feed/plan-scope"):
    text = raw if raw is not None else json.dumps(body)
    event = {
        "requestContext": {"http": {"method": "POST"}},
        "rawPath": path,
        "headers": {"Cookie": "enceladus_id_token=test-token", "Content-Type": "application/json"} if authed else {},
        "body": base64.b64encode(text.encode()).decode() if b64 else text,
        "isBase64Encoded": b64,
    }
    return feed_query.lambda_handler(event, None)


def _get(query=None):
    return t05._call("/api/v1/feed/plan-scope", query)


def _ok(resp):
    assert resp["statusCode"] == 200, resp
    return json.loads(resp["body"])


def _world_items():
    return [
        _plan_item("ENC-PLN-002", "2026-11-01T00:00:00Z", ["ENC-TSK-B"]),
        _plan_item("DVP-PLN-005", "2026-12-01T00:00:00Z", ["DVP-TSK-X"], project="devops"),
        _task_item("ENC-TSK-B", first_checked_out_at="2026-11-02T00:00:00Z"),
        _task_item("ENC-TSK-B1", parent="ENC-TSK-B", created_at="2026-11-03T00:00:00Z", closed_at="2026-11-04T00:00:00Z"),
        _task_item("DVP-TSK-X", project="devops"),
        _issue_item("ENC-ISS-9", parent="ENC-TSK-B"),
    ]


# --- D-1a: created_at on plan corpus and delta rows only ---------------------------------------------------------------


def test_corpus_plan_rows_carry_created_at_and_task_rows_do_not(world):
    world(_world_items())
    rows = {r["record_id"]: r for r in feed_query._get_corpus_entries() if r["source"] == "tracker"}
    assert rows["ENC-PLN-002"]["attrs"]["created_at"] == "2026-11-01T00:00:00Z"
    assert rows["DVP-PLN-005"]["attrs"]["created_at"] == "2026-12-01T00:00:00Z"
    for record_id, row in rows.items():
        stamps = set(STAMPS) & set(row["attrs"])
        if row["record_type"] == "plan":
            assert stamps == {"created_at"}, record_id
        else:
            assert not stamps, record_id  # tasks and issues keep D-26, though their items carry created_at


def test_delta_plan_row_carries_created_at_and_task_row_does_not():
    plan = feed_query._delta_corpus_entry(_plan_item("ENC-PLN-002", "2026-11-01T00:00:00Z", ["ENC-TSK-B"]), "enceladus")
    task = feed_query._delta_corpus_entry(
        _task_item("ENC-TSK-B", first_checked_out_at="2026-11-02T00:00:00Z", closed_at="2026-11-03T00:00:00Z"), "enceladus"
    )
    assert plan["attrs"]["created_at"] == "2026-11-01T00:00:00Z"
    assert not {"first_checked_out_at", "closed_at"} & set(plan["attrs"])
    assert not set(STAMPS) & set(task["attrs"])


def test_plan_row_growth_is_one_short_field_so_the_seed_grows_under_12_kb():
    """Section 9.2: growth from the plan field at most 12 KB. The live measure is in the task worklog; this pins the
    per-row cost so 219 plans (2026-12-22) cannot exceed it: json.dumps adds ', "created_at": "<20-char ISO>"'."""
    record = {"plan_id": "ENC-PLN-108", "project_id": "enceladus", "title": "p", "status": "started",
              "priority": "P1", "updated_at": "2026-11-19T00:00:00Z", "objectives_set": ["ENC-TSK-S94"]}
    before = json.dumps(corpus.build_tracker_entries_from_records([], [], [], [], [record])[0])
    after = json.dumps(
        corpus.build_tracker_entries_from_records([], [], [], [], [{**record, "created_at": "2026-11-19T00:29:27Z"}])[0]
    )
    per_row = len(after.encode()) - len(before.encode())
    assert per_row == 38
    assert per_row * 300 < 12 * 1024  # headroom: 300 plans still fit


# --- D-2: POST /feed/plan-scope ----------------------------------------------------------------------------------------


def test_post_with_zero_ids_returns_no_rows_and_reads_nothing(world, no_scan):
    fake = world(_world_items())
    for body in ({"ids": []}, {}):
        out = _ok(_post(body))
        assert out["items"] == [] and out["requested"] == 0 and out["plan_count"] == out["task_count"] == 0
        assert out["scope"] == corpus.LENS_SCOPE_PLAN
    assert fake.batch_get_keys == [] and fake.paginations == 0


def test_post_with_one_plan_id_returns_its_plan_row_with_created_at(world, no_scan):
    world(_world_items())
    out = _ok(_post({"ids": ["ENC-PLN-002"]}))
    assert [r["record_id"] for r in out["items"]] == ["ENC-PLN-002"]
    row = out["items"][0]
    assert row["attrs"]["created_at"] == "2026-11-01T00:00:00Z"
    assert row["attrs"]["objectives_set"] == ["ENC-TSK-B"]
    assert out["plan_count"] == 1 and out["task_count"] == 0 and out["skipped"] == 0


def test_post_returns_plans_then_tasks_in_request_order_with_the_three_timestamps(world, no_scan):
    fake = world(_world_items())
    ids = ["ENC-TSK-B1", "DVP-PLN-005", "ENC-TSK-B", "ENC-PLN-002", "DVP-TSK-X"]
    out = _ok(_post({"ids": ids}))
    assert [r["record_id"] for r in out["items"]] == ["DVP-PLN-005", "ENC-PLN-002", "ENC-TSK-B1", "ENC-TSK-B", "DVP-TSK-X"]
    rows = {r["record_id"]: r for r in out["items"]}
    assert rows["ENC-TSK-B1"]["attrs"]["closed_at"] == "2026-11-04T00:00:00Z"
    assert rows["ENC-TSK-B1"]["attrs"]["created_at"] == "2026-11-03T00:00:00Z"
    assert rows["ENC-TSK-B"]["attrs"]["first_checked_out_at"] == "2026-11-02T00:00:00Z"
    assert rows["DVP-TSK-X"]["project_id"] == "devops"
    # Keyed from the prefix: the devops ids went to the devops partition, and only named records were read.
    assert sorted(fake.batch_get_keys) == sorted(
        ["task#ENC-TSK-B1", "plan#DVP-PLN-005", "task#ENC-TSK-B", "plan#ENC-PLN-002", "task#DVP-TSK-X"]
    )
    assert fake.paginations == 0  # no plan query, no tracker load


def test_post_rows_are_the_get_routes_rows(world):
    world(_world_items())
    got = {r["record_id"]: r for r in _ok(_get())["items"]}
    posted = {r["record_id"]: r for r in _ok(_post({"ids": list(got)}))["items"]}
    assert set(posted) == set(got)
    for record_id, row in posted.items():
        assert row == got[record_id], record_id  # one row contract: byte-for-byte the same row


def test_post_with_1000_ids_is_accepted_and_reads_in_batches_of_100(world, no_scan):
    items = [_task_item(f"ENC-TSK-{n:04d}") for n in range(1000)]
    fake = world(items)
    out = _ok(_post({"ids": [f"ENC-TSK-{n:04d}" for n in range(1000)]}))
    assert out["requested"] == 1000 and out["task_count"] == 1000 and out["skipped"] == 0
    assert len(fake.batch_get_keys) == 1000


def test_post_with_more_than_1000_ids_is_a_400(world, no_scan):
    fake = world(_world_items())
    resp = _post({"ids": [f"ENC-TSK-{n:04d}" for n in range(1001)]})
    assert resp["statusCode"] == 400
    assert "1000" in json.loads(resp["body"])["error"]
    assert fake.batch_get_keys == []


def test_post_skips_unknown_ids_without_failing(world, no_scan):
    fake = world(_world_items())
    ids = [
        "ENC-PLN-002",
        "ENC-TSK-NOPE",  # well formed, no such record
        "ZZZ-TSK-1",  # unknown prefix
        "ENC-ISS-9",  # not a plan or a task
        "not an id",
        "",  # blank: dropped before counting
        "ENC-PLN-002",  # duplicate: de-duplicated
    ]
    out = _ok(_post({"ids": ids}))
    assert [r["record_id"] for r in out["items"]] == ["ENC-PLN-002"]
    assert out["requested"] == 5 and out["skipped"] == 4
    assert sorted(fake.batch_get_keys) == ["plan#ENC-PLN-002", "task#ENC-TSK-NOPE"]


def test_post_skips_tasks_closed_past_the_corpus_window(world, no_scan):
    world([_task_item("ENC-TSK-OLD", status="closed", closed_at="2020-01-01T00:00:00Z", updated_at="2020-01-01T00:00:00Z")])
    out = _ok(_post({"ids": ["ENC-TSK-OLD"]}))
    assert out["items"] == [] and out["skipped"] == 1


def test_post_keys_by_the_project_the_client_names_not_by_the_prefix(world, no_scan, monkeypatch):
    """Gamma's shape, which the first gamma reading hit: prod-copied ids (ENC-*) live in projects whose gamma prefix is
    different (ZNC). Keyed by prefix every id was skipped; keyed by the project from the client's corpus row, none is."""
    fake = world(_world_items(), projects=[{"project_id": "enceladus", "prefix": "ZNC"}, {"project_id": "devops", "prefix": "ZVP"}])
    scans = []
    real = feed_query._get_active_projects
    monkeypatch.setattr(feed_query, "_get_active_projects", lambda: scans.append(1) or real())
    asks = [
        {"id": "ENC-PLN-002", "project_id": "enceladus"},
        {"id": "ENC-TSK-B", "project_id": "enceladus"},
        {"id": "DVP-TSK-X", "project_id": "devops"},
    ]
    out = _ok(_post({"ids": asks}))
    assert [r["record_id"] for r in out["items"]] == ["ENC-PLN-002", "ENC-TSK-B", "DVP-TSK-X"]
    assert out["skipped"] == 0
    assert scans == []  # every ask named its project: no projects read at all
    assert sorted(fake.batch_get_keys) == ["plan#ENC-PLN-002", "task#DVP-TSK-X", "task#ENC-TSK-B"]
    # The same ids bare fall back to the prefix, which does not match here: skipped, never an error.
    bare = _ok(_post({"ids": [a["id"] for a in asks]}))
    assert bare["items"] == [] and bare["skipped"] == 3


def test_post_mixes_named_and_bare_entries_and_dedupes_by_id(world, no_scan):
    world(_world_items())
    out = _ok(_post({"ids": [{"id": "ENC-PLN-002", "project_id": "enceladus"}, "ENC-PLN-002", "DVP-PLN-005", {"id": " ", "project_id": "x"}]}))
    assert [r["record_id"] for r in out["items"]] == ["ENC-PLN-002", "DVP-PLN-005"]
    assert out["requested"] == 2


@pytest.mark.parametrize(
    "raw",
    [
        '{"ids": "ENC-PLN-002"}',
        '{"ids": [1, 2]}',
        '{"ids": [null]}',
        "[]",
        "{not json",
        '{"ids": [{"project_id": "enceladus"}]}',
        '{"ids": [{"id": "ENC-PLN-002", "project_id": 7}]}',
    ],
)
def test_post_rejects_a_malformed_body(world, no_scan, raw):
    world(_world_items())
    assert _post(None, raw=raw)["statusCode"] == 400


def test_post_accepts_a_base64_encoded_body(world, no_scan):
    world(_world_items())
    out = _ok(_post({"ids": ["ENC-PLN-002"]}, b64=True))
    assert [r["record_id"] for r in out["items"]] == ["ENC-PLN-002"]


def test_post_requires_auth(world):
    world(_world_items())
    assert _post({"ids": ["ENC-PLN-002"]}, authed=False)["statusCode"] == 401


def test_get_plan_scope_is_unchanged_beside_the_post(world):
    """GET keeps its contract for service-worker-cached bundles: newest plans plus trees, parent index included."""
    world(_world_items())
    out = _ok(_get())
    assert out["page_size"] == 20 and out["total_plans"] == 2
    assert [r["record_id"] for r in out["items"] if r["record_type"] == "plan"] == ["DVP-PLN-005", "ENC-PLN-002"]
    assert {r["record_id"] for r in out["items"] if r["record_type"] == "task"} == {"ENC-TSK-B", "ENC-TSK-B1", "DVP-TSK-X"}


def test_active_projects_carry_their_prefix(monkeypatch):
    class _Scan:
        def __init__(self):
            self.kwargs = None

        def scan(self, **kwargs):
            self.kwargs = kwargs
            return {"Items": [
                {"project_id": {"S": "enceladus"}, "prefix": {"S": "enc"}},
                {"project_id": {"S": "legacy"}},
            ]}

    fake = _Scan()
    monkeypatch.setattr(feed_query, "_get_ddb", lambda: fake)
    monkeypatch.setattr(feed_query, "_project_cache", None)
    monkeypatch.setattr(feed_query, "_project_cache_at", 0.0)
    assert feed_query._get_active_projects() == [{"project_id": "enceladus", "prefix": "ENC"}, {"project_id": "legacy"}]
    assert fake.kwargs["ExpressionAttributeNames"] == {"#pfx": "prefix"}
