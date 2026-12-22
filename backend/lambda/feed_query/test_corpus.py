"""Unit tests for feed corpus pagination (ENC-TSK-L23)."""

from __future__ import annotations

import importlib.util
import os

_CORPUS_SPEC = importlib.util.spec_from_file_location(
    "feed_corpus",
    os.path.join(os.path.dirname(__file__), "corpus.py"),
)
corpus = importlib.util.module_from_spec(_CORPUS_SPEC)
assert _CORPUS_SPEC.loader is not None
_CORPUS_SPEC.loader.exec_module(corpus)


def _entry(
    record_id: str,
    *,
    record_type: str = "task",
    project_id: str = "enceladus",
    title: str = "Alpha",
    updated_at: str = "2026-07-05T10:00:00Z",
    status: str = "open",
    priority: str = "P1",
) -> dict:
    return corpus.build_tracker_entry(
        record_type,
        record_id,
        project_id,
        title,
        updated_at,
        {"status": status, "priority": priority},
    )


def test_paginate_returns_next_cursor_and_facets():
    entries = [
        _entry("ENC-TSK-BBB", updated_at="2026-07-05T11:00:00Z"),
        _entry("ENC-TSK-AAA", updated_at="2026-07-05T10:00:00Z"),
        corpus.build_document_entry(
            {
                "document_id": "DOC-123",
                "project_id": "enceladus",
                "title": "Doc",
                "status": "active",
                "updated_at": "2026-07-05T09:00:00Z",
                "keywords": ["wave-b"],
            }
        ),
    ]
    entries = [entry for entry in entries if entry]

    first = corpus.paginate_corpus(entries, {"limit": 2, "sort": "updated_at_desc"})
    assert len(first["items"]) == 2
    assert first["items"][0]["record_id"] == "ENC-TSK-BBB"
    assert first["next_cursor"]
    assert first["facets"]["record_type"]["task"] == 2
    assert first["facets"]["record_type"]["document"] == 1

    second = corpus.paginate_corpus(
        entries,
        {"limit": 2, "sort": "updated_at_desc", "cursor": first["next_cursor"]},
    )
    assert len(second["items"]) == 1
    assert second["items"][0]["record_id"] == "DOC-123"
    assert second["next_cursor"] is None


def test_filter_by_record_type_and_query():
    entries = [
        _entry("ENC-TSK-AAA", title="Search alpha"),
        _entry("ENC-ISS-BBB", record_type="issue", title="Other"),
    ]
    page = corpus.paginate_corpus(
        entries,
        {"limit": 10, "record_type": ["task"], "q": "search"},
    )
    assert page["total_matches"] == 1
    assert page["items"][0]["record_id"] == "ENC-TSK-AAA"


def test_invalid_cursor_decode_returns_none():
    assert corpus.decode_cursor("not-valid") is None


def test_s28_meta_rows_are_never_documents():
    """ENC-ISS-903: ENC-TSK-S28 audit#/idem# rows in DOCUMENTS_TABLE are bookkeeping (corpus and document delta)."""
    audit = {"document_id": "audit#DOC-BA9C5729413C#2026-11-07T06:55:09.367765Z#f51a4002"}
    idem = {"document_id": "idem#enceladus#key-1#marker"}
    for row in (audit, idem):
        assert corpus.is_document_counter_row(row)  # the document delta skips on this predicate
        assert corpus.build_document_entry(row) is None
    assert not corpus.is_document_counter_row({"document_id": "DOC-AUDIT"})
    entries = [
        entry
        for entry in (
            corpus.build_document_entry(row)
            for row in (audit, idem, {"document_id": "DOC-A", "title": "A", "updated_at": "2026-11-07T00:00:00Z"})
        )
        if entry
    ]
    page = corpus.paginate_corpus(entries, corpus.parse_corpus_query({"limit": "10"}))
    assert [item["record_id"] for item in page["items"]] == ["DOC-A"]
    assert page["facets"]["record_type"] == {"document": 1}


def _walk(entries, limit, monkeypatch, signed):
    if signed:
        monkeypatch.setenv("COORDINATION_INTERNAL_API_KEY", "test-key-iss-903")
    else:
        monkeypatch.delenv("COORDINATION_INTERNAL_API_KEY", raising=False)
        monkeypatch.delenv("FEED_CURSOR_KEYS", raising=False)
    seen, cursor, pages = [], None, 0
    while True:
        query = corpus.parse_corpus_query({"limit": str(limit), **({"cursor": cursor} if cursor else {})})
        if cursor:
            # the handler's pre-check (lambda_function._handle_corpus): a None here is the 400 cursor_invalid
            assert corpus.decode_cursor(cursor, corpus.cursor_filter(query)) is not None
        page = corpus.paginate_corpus(entries, query)
        seen += [item["record_id"] for item in page["items"]]
        pages += 1
        cursor = page["next_cursor"]
        if not cursor or pages > 20:
            return seen, cursor


def test_walk_crosses_rows_without_a_sort_value(monkeypatch):
    """ENC-ISS-903: a page ending on a row with no updated_at/created_at mints a cursor with an empty sort value;
    the server must accept that cursor, or a full walk stops there with 400 cursor_invalid."""
    entries = [_entry("ENC-TSK-A", updated_at="2026-11-07T02:00:00Z"), _entry("ENC-TSK-B", updated_at="2026-11-07T01:00:00Z")]
    entries += [
        corpus.build_document_entry({"document_id": f"DOC-NODATE{i}", "title": f"No date {i}"}) for i in range(5)
    ]
    assert all(e["updated_at"] is None for e in entries[2:])
    for signed in (True, False):
        seen, cursor = _walk(entries, 2, monkeypatch, signed)
        assert cursor is None
        assert sorted(seen) == sorted(e["record_id"] for e in entries)
        assert len(seen) == len(set(seen))


def test_document_entry_skips_deleted():
    assert corpus.build_document_entry({"document_id": "DOC-1", "status": "deleted"}) is None


def test_paginate_cursor_key_missing_order_seeks_instead_of_restarting():
    # ENC-ISS-711: a continuation can be served by a container whose per-
    # container corpus cache lacks the cursor's exact record. The resume must
    # land order-positionally (first row strictly after the cursor position),
    # never silently restart from the top.
    entries = [
        _entry("ENC-TSK-FFF", updated_at="2026-07-05T15:00:00Z"),
        _entry("ENC-TSK-EEE", updated_at="2026-07-05T14:00:00Z"),
        _entry("ENC-TSK-DDD", updated_at="2026-07-05T13:00:00Z"),
        _entry("ENC-TSK-CCC", updated_at="2026-07-05T12:00:00Z"),
        _entry("ENC-TSK-BBB", updated_at="2026-07-05T11:00:00Z"),
        _entry("ENC-TSK-AAA", updated_at="2026-07-05T10:00:00Z"),
    ]
    first = corpus.paginate_corpus(entries, {"limit": 2, "sort": "updated_at_desc"})
    assert [i["record_id"] for i in first["items"]] == ["ENC-TSK-FFF", "ENC-TSK-EEE"]
    cursor = first["next_cursor"]
    assert cursor

    # The "other container": ENC-TSK-EEE is absent from its cache entirely.
    other = [e for e in entries if e["record_id"] != "ENC-TSK-EEE"]
    second = corpus.paginate_corpus(
        other, {"limit": 2, "sort": "updated_at_desc", "cursor": cursor}
    )
    assert [i["record_id"] for i in second["items"]] == ["ENC-TSK-DDD", "ENC-TSK-CCC"]


def test_paginate_cursor_key_missing_desc_tiebreak():
    # Equal updated_at rows order record_key DESC under the reverse-tuple sort;
    # the order-seek must resume strictly after (ts, key) in that ordering.
    ts = "2026-07-05T12:00:00Z"
    entries = [
        _entry("ENC-TSK-CCC", updated_at=ts),
        _entry("ENC-TSK-BBB", updated_at=ts),
        _entry("ENC-TSK-AAA", updated_at=ts),
    ]
    first = corpus.paginate_corpus(entries, {"limit": 1, "sort": "updated_at_desc"})
    assert first["items"][0]["record_id"] == "ENC-TSK-CCC"
    cursor = first["next_cursor"]

    other = [e for e in entries if e["record_id"] != "ENC-TSK-CCC"]
    second = corpus.paginate_corpus(
        other, {"limit": 2, "sort": "updated_at_desc", "cursor": cursor}
    )
    assert [i["record_id"] for i in second["items"]] == ["ENC-TSK-BBB", "ENC-TSK-AAA"]


def test_paginate_cursor_key_missing_asc_sort_order_seeks():
    entries = [
        _entry("ENC-TSK-AAA", updated_at="2026-07-05T10:00:00Z"),
        _entry("ENC-TSK-BBB", updated_at="2026-07-05T11:00:00Z"),
        _entry("ENC-TSK-CCC", updated_at="2026-07-05T12:00:00Z"),
        _entry("ENC-TSK-DDD", updated_at="2026-07-05T13:00:00Z"),
    ]
    first = corpus.paginate_corpus(entries, {"limit": 2, "sort": "record_id_asc"})
    assert [i["record_id"] for i in first["items"]] == ["ENC-TSK-AAA", "ENC-TSK-BBB"]
    cursor = first["next_cursor"]

    other = [e for e in entries if e["record_id"] != "ENC-TSK-BBB"]
    second = corpus.paginate_corpus(
        other, {"limit": 2, "sort": "record_id_asc", "cursor": cursor}
    )
    assert [i["record_id"] for i in second["items"]] == ["ENC-TSK-CCC", "ENC-TSK-DDD"]


# ---------------------------------------------------------------------------
# ENC-TSK-P60 — list-field normalisation + tracker attr enrichment
# ---------------------------------------------------------------------------


def test_normalize_str_list_coerces_string_to_one_element_list():
    assert corpus.normalize_str_list("frontend", "ENC-TSK-XXX", "components") == ["frontend"]


def test_normalize_str_list_passes_lists_and_rejects_garbage():
    assert corpus.normalize_str_list(["a", " b ", ""]) == ["a", "b"]
    assert corpus.normalize_str_list(None) == []
    assert corpus.normalize_str_list(123) == []
    assert corpus.normalize_str_list("   ") == []


def test_tracker_entries_carry_components_tags_checkout_state_as_arrays():
    tasks = [
        {
            "task_id": "ENC-TSK-AAA",
            "project_id": "enceladus",
            "title": "A task",
            "status": "open",
            "priority": "P1",
            "category": "implementation",
            "updated_at": "2026-08-27T00:00:00Z",
            "components": "frontend",  # the string anomaly (ENC-ISS-714)
            "checkout_state": "checked_out",
        }
    ]
    entries = corpus.build_tracker_entries_from_records(tasks, [], [], [], [])
    attrs = entries[0]["attrs"]
    assert attrs["components"] == ["frontend"]
    assert attrs["checkout_state"] == "checked_out"
    assert attrs["status"] == "open"
    assert attrs["priority"] == "P1"


def test_tracker_entries_omit_empty_list_fields():
    plans = [
        {
            "plan_id": "ENC-PLN-ZZZ",
            "project_id": "enceladus",
            "title": "A plan",
            "status": "started",
            "priority": "P0",
            "category": "operational",
            "updated_at": "2026-08-27T00:00:00Z",
        }
    ]
    entries = corpus.build_tracker_entries_from_records([], [], [], [], plans)
    attrs = entries[0]["attrs"]
    assert "components" not in attrs
    assert "tags" not in attrs
    assert attrs["status"] == "started"
    assert attrs["priority"] == "P0"


def test_counter_sentinel_is_never_a_document():
    """ENC-TSK-Q34 AC-5: the DOCUMENTS_TABLE counter row is bookkeeping."""
    assert corpus.build_document_entry({"document_id": "__COUNTER__VERSION_SEQ__"}) is None
    assert corpus.build_document_entry({"document_id": "DOC-X", "record_type": "counter"}) is None
    entries = [
        entry
        for entry in (
            corpus.build_document_entry(row)
            for row in (
                {"document_id": "__COUNTER__VERSION_SEQ__", "record_type": "counter"},
                {"document_id": "DOC-A", "title": "A", "updated_at": "2026-10-08T00:00:00Z"},
            )
        )
        if entry
    ]
    page = corpus.paginate_corpus(entries, corpus.parse_corpus_query({"limit": "10"}))
    assert page["total_matches"] == 1
    assert page["facets"]["record_type"] == {"document": 1}
    assert [item["record_id"] for item in page["items"]] == ["DOC-A"]


def test_public_items_carry_version_seq_per_space():
    """ENC-TSK-Q34 AC-2: tracker and document entries expose their own seq."""
    tracker = corpus.build_tracker_entries_from_records(
        [{"task_id": "ENC-TSK-1", "project_id": "enceladus", "title": "T", "updated_at": "2026-10-08T01:00:00Z", "version_seq": 5101}],
        [], [], [], [],
    )
    document = corpus.build_document_entry(
        {"document_id": "DOC-B", "title": "B", "updated_at": "2026-10-08T02:00:00Z", "version_seq": 185}
    )
    legacy = corpus.build_document_entry({"document_id": "DOC-C", "title": "C", "updated_at": "2026-01-01T00:00:00Z"})
    page = corpus.paginate_corpus(tracker + [document, legacy], corpus.parse_corpus_query({"limit": "10"}))
    by_id = {item["record_id"]: item for item in page["items"]}
    assert by_id["ENC-TSK-1"]["version_seq"] == 5101
    assert by_id["DOC-B"]["version_seq"] == 185
    assert "version_seq" not in by_id["DOC-C"]


# --- ENC-TSK-S97-0A (ENC-PLN-108 W2.1): corpus lens attributes (rulings D-26 / D-27 / D-28) ---------------------------

# D-26: measured against the live corpus these three are ~89 percent of the widening's cost. They must never ride a
# corpus or delta row; the Plans page gets them from ENC-TSK-T05's plan-scoped read.
_FORBIDDEN_LENS_ATTRS = ("created_at", "first_checked_out_at", "closed_at")
_ALLOWED_NEW_ATTRS = {"objectives_set", "parent", "wave"}
_BASE_ATTRS = {"status", "priority", "category", "severity", "components", "tags", "checkout_state"}


def _plan_record(**over) -> dict:
    return {
        "plan_id": "ENC-PLN-001",
        "project_id": "enceladus",
        "title": "A plan",
        "status": "started",
        "priority": "P1",
        "category": "operational",
        "updated_at": "2026-11-19T00:00:00Z",
        **over,
    }


def _task_record(**over) -> dict:
    return {
        "task_id": "ENC-TSK-AAA",
        "project_id": "enceladus",
        "title": "A task",
        "status": "open",
        "priority": "P1",
        "category": "implementation",
        "updated_at": "2026-11-19T00:00:00Z",
        **over,
    }


def _attrs_for(tasks=(), plans=()) -> dict:
    entries = corpus.build_tracker_entries_from_records(list(tasks), [], [], [], list(plans))
    assert len(entries) == 1
    return entries[0]["attrs"]


def test_plan_row_carries_objectives_set_in_stored_order():
    # Deliberately not alphabetical and with a repeat-free but non-sorted order: stored order is the contract.
    stored = ["ENC-TSK-300", "ENC-TSK-100", "ENC-TSK-200"]
    attrs = _attrs_for(plans=[_plan_record(objectives_set=stored)])
    assert attrs["objectives_set"] == stored
    assert "parent" not in attrs and "wave" not in attrs


def test_plan_row_omits_empty_objectives_set():
    for empty in ([], None, "", ["", "  "]):
        attrs = _attrs_for(plans=[_plan_record(objectives_set=empty)])
        assert "objectives_set" not in attrs, empty
    assert "objectives_set" not in _attrs_for(plans=[_plan_record()])


def test_task_row_carries_parent_when_it_has_one():
    attrs = _attrs_for(tasks=[_task_record(parent="ENC-TSK-PPP")])
    assert attrs["parent"] == "ENC-TSK-PPP"
    assert "objectives_set" not in attrs


def test_task_row_omits_parent_when_it_has_none():
    for none in (None, "", "   "):
        assert "parent" not in _attrs_for(tasks=[_task_record(parent=none)]), none
    assert "parent" not in _attrs_for(tasks=[_task_record()])


def test_task_row_carries_wave_when_set_and_omits_it_otherwise():
    assert _attrs_for(tasks=[_task_record(wave="W2.1")])["wave"] == "W2.1"
    for none in (None, ""):
        assert "wave" not in _attrs_for(tasks=[_task_record(wave=none)]), none
    assert "wave" not in _attrs_for(tasks=[_task_record()])


def test_parent_and_wave_ride_task_rows_only():
    # objectives_set is a plan attribute; parent/wave are task attributes. A stray value on another type is ignored.
    plan_attrs = _attrs_for(plans=[_plan_record(parent="ENC-TSK-X", wave="W1")])
    assert "parent" not in plan_attrs and "wave" not in plan_attrs
    task_attrs = _attrs_for(tasks=[_task_record(objectives_set=["ENC-TSK-1"])])
    assert "objectives_set" not in task_attrs
    issue_entries = corpus.build_tracker_entries_from_records(
        [], [{"issue_id": "ENC-ISS-1", "project_id": "enceladus", "parent": "ENC-FTR-1", "wave": "W1",
              "objectives_set": ["X"], "status": "open", "priority": "P2"}], [], [], [],
    )
    assert not _ALLOWED_NEW_ATTRS & set(issue_entries[0]["attrs"])


def test_lifecycle_timestamps_are_absent_from_corpus_rows():
    """AC-3 / ruling D-26: created_at, first_checked_out_at and closed_at are NOT corpus attributes, even when the
    source record carries every one of them. Guards against a later change quietly reintroducing the widening."""
    stamped = {
        "created_at": "2026-01-01T00:00:00Z",
        "first_checked_out_at": "2026-01-02T00:00:00Z",
        "closed_at": "2026-01-03T00:00:00Z",
    }
    entries = corpus.build_tracker_entries_from_records(
        [_task_record(parent="ENC-TSK-P", wave="W2.1", **stamped)],
        [_task_record(**stamped) | {"issue_id": "ENC-ISS-1"}],
        [_task_record(**stamped) | {"feature_id": "ENC-FTR-1"}],
        [_task_record(**stamped) | {"lesson_id": "ENC-LSN-1"}],
        [_plan_record(objectives_set=["ENC-TSK-1"], **stamped)],
    )
    assert len(entries) == 5
    for entry in entries:
        # ENC-TSK-T46 (DOC-AE30A50B5D31 D-1a, io's Q-1 ruling): a PLAN row carries created_at; nothing else does.
        allowed_here = {"created_at"} if entry["record_type"] == "plan" else set()
        for key in _FORBIDDEN_LENS_ATTRS:
            assert key not in entry, (entry["record_id"], key)
            if key in allowed_here:
                assert entry["attrs"][key] == stamped[key], (entry["record_id"], key)
            else:
                assert key not in entry["attrs"], (entry["record_id"], key)
    # A fully populated row grows by exactly the three allowed attributes (plus created_at on a plan) and nothing else.
    for entry in entries:
        extra = {"created_at"} if entry["record_type"] == "plan" else set()
        assert set(entry["attrs"]) <= _BASE_ATTRS | _ALLOWED_NEW_ATTRS | extra, entry["record_id"]


def test_lens_attrs_never_emits_the_forbidden_timestamps():
    everything = {**_task_record(parent="P", wave="W1", objectives_set=["A"]),
                  "created_at": "x", "first_checked_out_at": "y", "closed_at": "z"}
    for record_type in ("task", "issue", "feature", "lesson"):
        out = corpus.lens_attrs(record_type, "ID-1", everything)
        assert set(out) <= _ALLOWED_NEW_ATTRS
        assert not set(out) & set(_FORBIDDEN_LENS_ATTRS)
    # ENC-TSK-T46 (D-1a): the plan row's one exception is created_at; the other two stay off.
    plan_out = corpus.lens_attrs("plan", "ID-1", everything)
    assert set(plan_out) <= _ALLOWED_NEW_ATTRS | {"created_at"}
    assert plan_out["created_at"] == "x"
    assert not set(plan_out) & {"first_checked_out_at", "closed_at"}


def test_plan_row_created_at_is_omitted_when_empty_and_never_invented():
    """ENC-TSK-T46 (D-1a): an undated plan carries no created_at rather than a null or a guess (it sorts last)."""
    for empty in (None, "", "   "):
        assert "created_at" not in _attrs_for(plans=[_plan_record(created_at=empty)]), empty
    assert "created_at" not in _attrs_for(plans=[_plan_record()])
    assert _attrs_for(plans=[_plan_record(created_at=" 2026-12-01T00:00:00Z ")])["created_at"] == "2026-12-01T00:00:00Z"
