"""Conformance tests for the governance analytics mart (BRD B3).

These are contract tests, not coverage theatre. Each one asserts a clause that
a governed document states in prose, so that violating the prose fails CI:

* ``DOC-3391173F2A5C`` -- metadata only; the substitution test; daily grain on
  every fact table from the outset.
* ``DOC-04AF8A02A8F7`` -- T2 layout, Parquet, declared registration, the
  mandatory freshness stamp.
* ``DOC-5E35E14DAD05`` -- schema is DECLARED; nothing is inferred.
* ``DOC-1E1EC5B7CE02`` -- full refresh; no partition keys.

Run: ``python3 -m pytest backend/lambda/governance_mart/ -q``
No AWS credentials required -- every test runs against synthetic corpora or
pure declarations.
"""

from __future__ import annotations

import os
import sys
from datetime import date, datetime, timedelta, timezone

import pytest

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(os.path.dirname(_HERE)))
sys.path.insert(0, os.path.join(_REPO, "backend", "lambda", "shared_layer", "python"))
sys.path.insert(0, _HERE)

from enceladus_shared.warehouse_registration import (  # noqa: E402
    DATA_OBJECT_NAME,
    STORAGE_FORMAT,
    build_contract,
)

import lambda_function  # noqa: E402
import mart_project  # noqa: E402
import mart_schema  # noqa: E402
from mart_source import is_sentinel  # noqa: E402


MART_BUCKET = "devops-agentcli-compute"


# ---------------------------------------------------------------------------
# The declaration
# ---------------------------------------------------------------------------


def test_seven_tables_declared():
    """DVP-TSK-648 AC-1: all seven tables, named exactly as the BRD names them."""
    assert mart_schema.table_names() == [
        "dim_record",
        "fact_record_daily",
        "fact_record_transition",
        "dim_document",
        "fact_document_daily",
        "fact_session_daily",
        "fact_graph_health_daily",
    ]


def test_every_fact_table_carries_snapshot_date():
    """DVP-TSK-648 AC-2 / DOC-3391173F2A5C: daily grain is the INITIAL shape."""
    assert len(mart_schema.FACT_TABLES) == 5
    for name in mart_schema.FACT_TABLES:
        assert "snapshot_date" in mart_schema.MART_TABLES[name].column_names, name
    mart_schema.assert_daily_grain()


def test_every_table_carries_the_freshness_stamp():
    """DOC-04AF8A02A8F7: the freshness column is MANDATORY, not optional."""
    for name in mart_schema.table_names():
        assert mart_schema.FRESHNESS_COLUMN in mart_schema.MART_TABLES[name].column_names, name


@pytest.mark.parametrize("table", mart_schema.MART_TABLE_ORDER)
def test_declaration_satisfies_the_shared_contract(table):
    """Every declared table survives the B2-R2 library's own validation.

    ``build_contract`` touches no AWS API, so this is a pure conformance check
    of names, types, reserved words, and the freshness column.
    """
    contract = build_contract(
        project=mart_schema.MART_PROJECT,
        table=table,
        columns=mart_schema.columns_for(table),
        bucket=MART_BUCKET,
        database="devops",
    )
    assert contract.trino_identifier == "hive.devops.%s" % table
    assert contract.location == "s3://%s/warehouse/devops/%s/" % (MART_BUCKET, table)
    # One object per table at a CONSTANT key: this is what makes file count
    # invariant across refreshes (DOC-1E1EC5B7CE02).
    assert contract.s3_key == "warehouse/devops/%s/%s" % (table, DATA_OBJECT_NAME)
    assert contract.is_governed_layout


@pytest.mark.parametrize("table", mart_schema.MART_TABLE_ORDER)
def test_no_partition_keys(table):
    """DOC-1E1EC5B7CE02: full-refresh overwrite, so partition explosion is
    impossible by construction rather than by monitoring."""
    contract = build_contract(
        project=mart_schema.MART_PROJECT,
        table=table,
        columns=mart_schema.columns_for(table),
        bucket=MART_BUCKET,
        database="devops",
    )
    table_input = contract.glue_table_input()
    assert table_input["PartitionKeys"] == []
    assert table_input["Parameters"]["classification"] == STORAGE_FORMAT


# ---------------------------------------------------------------------------
# The substitution test -- DOC-3391173F2A5C, enforced
# ---------------------------------------------------------------------------

#: Column names that would reproduce what a record SAYS rather than what it IS.
#: Their appearance is itself the Risk R-4 drift signal, independent of any
#: size measurement -- so it is asserted here rather than left to a monitor.
_FORBIDDEN_SUBSTANCE_COLUMNS = frozenset(
    {
        "title", "description", "intent", "content", "body", "text",
        "acceptance_criteria", "criteria", "evidence", "worklog", "history",
        "notes", "technical_notes", "hypothesis", "user_story", "summary",
        "last_update_note", "compliance_warnings", "full_description",
        "claude_description", "prose", "comment",
    }
)


@pytest.mark.parametrize("table", mart_schema.MART_TABLE_ORDER)
def test_substitution_test_no_free_text_columns(table):
    """The standing test, applied mechanically to every declared column.

    'If a proposed column would let a reader substitute the mart for the record
    store, it does not belong.' A reader must be able to count, group, and
    trend -- and must NOT be able to reconstruct the record.
    """
    for name in mart_schema.MART_TABLES[table].column_names:
        assert name not in _FORBIDDEN_SUBSTANCE_COLUMNS, (
            "%s.%s reproduces record substance and violates the B3-R1 "
            "substitution test (DOC-3391173F2A5C)." % (table, name)
        )


def test_counts_not_contents_for_the_two_riskiest_sources():
    """Where substance was available, a COUNT was projected instead."""
    document_columns = mart_schema.MART_TABLES["dim_document"].column_names
    assert "compliance_warning_count" in document_columns
    assert "related_item_count" in document_columns
    assert "size_bytes" in document_columns  # how much, never what
    assert "content" not in document_columns
    # The transition table reads free-text history and emits only tokens.
    transition_columns = mart_schema.MART_TABLES["fact_record_transition"].column_names
    assert set(transition_columns) >= {"from_status", "to_status", "days_in_prior_status"}
    assert "description" not in transition_columns


# ---------------------------------------------------------------------------
# Projection behaviour
# ---------------------------------------------------------------------------


def _record(**overrides):
    base = {
        "project_id": "devops",
        "record_id": "task#DVP-TSK-001",
        "item_id": "DVP-TSK-001",
        "record_type": "task",
        "status": "closed",
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-05T00:00:00Z",
        "history": [],
    }
    base.update(overrides)
    return base


class _Corpus:
    def __init__(self, records=None, documents=None, sessions=None, agent_types=None):
        self.records = records or []
        self.documents = documents or []
        self.sessions = sessions or []
        self.agent_types = agent_types or []
        self.coordination_requests = []

    @property
    def agent_type_index(self):
        return {entry["agent_type_id"]: entry for entry in self.agent_types}

    def counts(self):
        return {"records": len(self.records), "documents": len(self.documents)}


def test_extract_transitions_recovers_the_chain_and_discards_the_prose():
    record = _record(
        history=[
            {"timestamp": "2026-01-01T00:00:00Z", "status": "created", "description": "Created via tracker API: something"},
            {"timestamp": "2026-01-02T00:00:00Z", "status": "worklog", "description": "Field 'status' set to 'in-progress' [provider=ENC-SES-0AA]"},
            {"timestamp": "2026-01-03T12:00:00Z", "status": "worklog", "description": "Field 'status' set to 'coding-complete' [provider=ENC-SES-0AA]"},
            {"timestamp": "2026-01-05T00:00:00Z", "status": "worklog", "description": "Status changed to 'closed' by someone"},
        ]
    )
    transitions = mart_project.extract_transitions(record)
    assert [(t["from_status"], t["to_status"]) for t in transitions] == [
        ("open", "in-progress"),
        ("in-progress", "coding-complete"),
        ("coding-complete", "closed"),
    ]
    assert transitions[0]["days_in_prior_status"] == pytest.approx(1.0)
    assert transitions[1]["days_in_prior_status"] == pytest.approx(1.5)
    # The prose that carried the transition is nowhere in the output.
    for transition in transitions:
        assert "description" not in transition
        assert not any("provider" in str(value) for value in transition.values())


def test_repeated_status_is_not_a_transition():
    """Re-asserting a status would inflate throughput and zero out cycle time."""
    record = _record(
        history=[
            {"timestamp": "2026-01-02T00:00:00Z", "status": "worklog", "description": "Field 'status' set to 'in-progress'"},
            {"timestamp": "2026-01-02T01:00:00Z", "status": "worklog", "description": "Field 'status' set to 'in-progress'"},
        ]
    )
    assert len(mart_project.extract_transitions(record)) == 1


def test_underscored_legacy_status_folds_to_the_governed_form():
    record = _record(
        history=[{"timestamp": "2026-01-02T00:00:00Z", "status": "worklog", "description": "Field 'status' set to 'in_progress' via tracker.py"}]
    )
    assert mart_project.extract_transitions(record)[0]["to_status"] == "in-progress"


def test_ontology_completeness_matches_the_record_store_rubric():
    """Verified against the live API: DVP-TSK-648 scores 55/70 -> 79."""
    record = _record(
        record_type="task",
        title="B3-R2 - Define and build the seven mart tables",
        priority="P1",
        category="implementation",
        intent="BRD B3-R2.",
        acceptance_criteria=[{"description": "x", "evidence_acceptance": False}],
        parent="DVP-TSK-613",
    )
    assert mart_project.ontology_completeness_score(record) == 79


def test_fact_record_daily_is_one_row_per_record_per_day():
    """`record_count` must partition the record set: no double counting when
    several transitions land on the same day."""
    record = _record(
        status="closed",
        created_at="2026-01-01T00:00:00Z",
        history=[
            {"timestamp": "2026-01-02T01:00:00Z", "status": "worklog", "description": "Field 'status' set to 'in-progress'"},
            {"timestamp": "2026-01-02T09:00:00Z", "status": "worklog", "description": "Field 'status' set to 'closed'"},
        ],
    )
    rows = mart_project.build_fact_record_daily(_Corpus(records=[record]), date(2026, 1, 3))
    by_day = {}
    for row in rows:
        by_day.setdefault(row["snapshot_date"], 0)
        by_day[row["snapshot_date"]] += row["record_count"]
    assert by_day == {date(2026, 1, 1): 1, date(2026, 1, 2): 1, date(2026, 1, 3): 1}
    # The day holds its LAST status, and the closure is counted once.
    day_two = [r for r in rows if r["snapshot_date"] == date(2026, 1, 2)]
    assert len(day_two) == 1 and day_two[0]["status"] == "closed"
    assert sum(r["closed_count"] for r in rows) == 1
    assert sum(r["opened_count"] for r in rows) == 1


def test_fact_record_daily_series_stops_at_last_day():
    """OBJ-6: the series is bounded by the refresh, so a refresh that stops
    running produces a chart that stops drawing."""
    rows = mart_project.build_fact_record_daily(_Corpus(records=[_record()]), date(2026, 1, 3))
    assert max(row["snapshot_date"] for row in rows) == date(2026, 1, 3)


def test_graph_health_declares_awaiting_upstream_columns_as_null():
    """DVP-TSK-678 AC-3 / risk R-11: DEFINED NOW, populated incrementally."""
    corpus = _Corpus(
        records=[
            _record(item_id="DVP-TSK-001", created_at="2026-01-01T00:00:00Z", parent="DVP-TSK-002"),
            _record(item_id="DVP-TSK-002", created_at="2026-01-01T00:00:00Z"),
            _record(item_id="DVP-TSK-003", created_at="2026-01-01T00:00:00Z", parent="DVP-TSK-999"),
        ]
    )
    rows = mart_project.build_fact_graph_health_daily(corpus, date(2026, 1, 2))
    assert rows, "graph health must not be empty while it waits for upstream"
    latest = rows[-1]
    assert latest["node_count"] == 3
    assert latest["edge_count"] == 1          # 001 -> 002 resolves
    assert latest["unresolved_edge_count"] == 1  # 003 -> 999 dangles
    assert latest["orphan_node_count"] == 1   # 003 has no resolvable edge
    for column in ("hot_tier_fraction", "percolation_margin", "fiedler_value", "demand_centroid_drift"):
        assert column in latest, "%s must be DECLARED now, not deferred" % column
        assert latest[column] is None, "%s has no upstream yet and must be NULL" % column


def test_graph_health_columns_are_declared_in_the_schema():
    columns = mart_schema.MART_TABLES["fact_graph_health_daily"].column_names
    for column in ("hot_tier_fraction", "percolation_margin", "fiedler_value", "demand_centroid_drift"):
        assert column in columns


def test_session_daily_attributes_records_and_keeps_empty_sessions():
    corpus = _Corpus(
        records=[
            _record(
                item_id="DVP-TSK-001",
                project_id="devops",
                history=[{"timestamp": "2026-01-02T00:00:00Z", "status": "worklog", "description": "Agent session checkout by ENC-SES-0AA [provider=ENC-SES-0AA]"}],
            )
        ],
        sessions=[
            {"session_id": "ENC-SES-0AA", "agent_type_id": "ENC-AGT-005", "created_at": "2026-01-02T00:00:00Z"},
            {"session_id": "ENC-SES-0AB", "agent_type_id": "ENC-AGT-005", "created_at": "2026-01-02T00:00:00Z"},
        ],
        agent_types=[{"agent_type_id": "ENC-AGT-005", "surface": "claude_code_cli", "model": "claude-sonnet-5"}],
    )
    rows = mart_project.build_fact_session_daily(corpus)
    attributed = [r for r in rows if r["project_id"] == "devops"]
    unattributed = [r for r in rows if r["project_id"] == "unattributed"]
    assert attributed[0]["session_count"] == 1 and attributed[0]["records_touched"] == 1
    assert attributed[0]["agent_type"] == "claude_code_cli"
    assert attributed[0]["model"] == "claude-sonnet-5"
    assert unattributed[0]["session_count"] == 1, "an allocated session that wrote nothing is signal, not noise"


def test_dim_record_projects_identifiers_never_substance():
    record = _record(
        title="a title the mart must not carry",
        description="a description the mart must not carry",
        components=["comp-devops-trino"],
        checkout_count=2,
        closed_count=1,
        history=[{"timestamp": "2026-01-05T00:00:00Z", "status": "worklog", "description": "Field 'status' set to 'closed'"}],
    )
    row = mart_project.build_dim_record(_Corpus(records=[record]))[0]
    assert row["record_id"] == "DVP-TSK-001"
    assert row["closed_at"] == "2026-01-05T00:00:00Z"
    assert row["component_ids"] == '["comp-devops-trino"]'
    serialized = str(row)
    assert "a title the mart must not carry" not in serialized
    assert "a description the mart must not carry" not in serialized


def test_sentinel_rows_are_never_governed_records():
    assert is_sentinel({"session_id": "counter#ENC-SES"})
    assert is_sentinel({"agent_type_id": "counter#ENC-AGT"})
    assert is_sentinel({"record_type": "counter"})
    assert not is_sentinel({"record_id": "task#DVP-TSK-648", "record_type": "task"})


def test_terminal_status_vocabulary_is_case_folded():
    assert mart_project.is_terminal("closed")
    assert mart_project.is_terminal("Completed")
    assert not mart_project.is_terminal("in-progress")
    assert not mart_project.is_terminal(None)


# ---------------------------------------------------------------------------
# ENC-TSK-O80: EventBridge Scheduler retries pin `last_day` via the
# `<aws.scheduler.scheduled-time>` context attribute (Target.Input on
# GovernanceMartScheduleGamma, 02-compute.yaml). Scheduler substitutes that
# placeholder with the schedule's INTENDED fire time -- constant across every
# retry attempt of one firing -- as an ISO-8601 string, e.g.
# "2026-08-23T06:00:00Z". These tests pin the handler's parsing of that shape
# so a future change to `_parse_last_day` can't silently break the one thing
# that makes a retry crossing midnight UTC still overwrite the day it was
# meant to, instead of quietly drifting onto the day it happened to run.
# ---------------------------------------------------------------------------


def test_parse_last_day_accepts_a_bare_date():
    assert lambda_function._parse_last_day("2026-08-23") == date(2026, 8, 23)


def test_parse_last_day_accepts_the_scheduler_scheduled_time_shape():
    # What Scheduler actually substitutes for <aws.scheduler.scheduled-time>.
    assert lambda_function._parse_last_day("2026-08-23T06:00:00Z") == date(2026, 8, 23)


def test_parse_last_day_pins_the_intended_day_across_a_late_retry():
    # The scenario retries introduce that a bare Rule never had to consider: a
    # retry firing after midnight UTC for a schedule that was meant to run the
    # day before. Because Input carries the ORIGINAL scheduled-time (constant
    # per firing, not per attempt), a retry at 00:12 the next day still
    # resolves to the day the schedule intended.
    original_fire_time = "2026-08-23T06:00:00Z"
    late_retry_wall_clock = date(2026, 8, 24)  # what datetime.now() would give
    resolved = lambda_function._parse_last_day(original_fire_time)
    assert resolved == date(2026, 8, 23)
    assert resolved != late_retry_wall_clock


def test_parse_last_day_treats_falsy_as_unset():
    assert lambda_function._parse_last_day(None) is None
    assert lambda_function._parse_last_day("") is None


# ---------------------------------------------------------------------------
# ENC-TSK-O81 -- dead-man's-switch heartbeat.
#
# The whole value of this signal is that it is emitted ONLY when the work
# genuinely landed. The paired alarm sets TreatMissingData: breaching, so a
# heartbeat on a path where nothing was written would not merely be noise --
# it would actively suppress the alarm that exists to catch a silent stop.
# That is the ENC-ISS-665 self-fulfilling-signal defect, and these tests exist
# to keep it from being reintroduced.
# ---------------------------------------------------------------------------


class _HeartbeatSpy:
    """Records put_metric_data calls instead of reaching CloudWatch."""

    def __init__(self):
        self.calls = []

    def put_metric_data(self, **kwargs):
        self.calls.append(kwargs)


@pytest.fixture
def heartbeat_spy(monkeypatch):
    spy = _HeartbeatSpy()
    monkeypatch.setattr(lambda_function.boto3, "client", lambda service: spy)
    return spy


class _Ctx:
    function_name = "devops-governance-mart-gamma"


def _summary(files=1):
    return {
        "write_timestamp": "2026-08-23T21:32:33Z",
        "table_count": 1,
        "total_rows": 1,
        "total_bytes": 1,
        "tables": [{"table": "dim_record", "files": files}],
    }


def _stub_refresh(monkeypatch, files=1):
    class _Result:
        def as_dict(self):
            return _summary(files=files)

    monkeypatch.setattr(lambda_function, "refresh_mart", lambda **kwargs: _Result())


def test_heartbeat_is_emitted_on_a_clean_run(monkeypatch, heartbeat_spy):
    _stub_refresh(monkeypatch)
    lambda_function.lambda_handler({}, _Ctx())

    assert len(heartbeat_spy.calls) == 1
    call = heartbeat_spy.calls[0]
    assert call["Namespace"] == "Enceladus/GovernanceMart"
    datum = call["MetricData"][0]
    assert datum["MetricName"] == "MartLastSuccess"
    assert datum["Value"] == 1
    assert datum["Dimensions"] == [
        {"Name": "FunctionName", "Value": "devops-governance-mart-gamma"}
    ]


def test_no_heartbeat_when_the_refresh_raises(monkeypatch, heartbeat_spy):
    """The failure path must stay silent: absence is what the alarm reads."""

    def _boom(**kwargs):
        raise RuntimeError("StorageWriteError NoSuchBucket")

    monkeypatch.setattr(lambda_function, "refresh_mart", _boom)
    with pytest.raises(RuntimeError):
        lambda_function.lambda_handler({}, _Ctx())

    assert heartbeat_spy.calls == []


def test_no_heartbeat_on_a_dry_run(monkeypatch, heartbeat_spy):
    """A dry run writes nothing, so it is not a day the series should count."""
    _stub_refresh(monkeypatch)
    lambda_function.lambda_handler({"dry_run": True}, _Ctx())

    assert heartbeat_spy.calls == []


def test_no_heartbeat_on_a_full_refresh_violation(monkeypatch, heartbeat_spy):
    """Objects landed, but in the WRONG SHAPE -- not a healthy day either."""
    _stub_refresh(monkeypatch, files=2)
    result = lambda_function.lambda_handler({}, _Ctx())

    assert result["body"]["full_refresh_violations"] == ["dim_record"]
    assert heartbeat_spy.calls == []


def test_publish_failure_does_not_fail_the_run(monkeypatch):
    """A telemetry fault must not become a data outage.

    The alarm fails safe in the correct direction: no datapoint breaches, which
    is a false alarm rather than a silent stop.
    """
    _stub_refresh(monkeypatch)

    class _Broken:
        def put_metric_data(self, **kwargs):
            raise lambda_function.ClientError({"Error": {"Code": "AccessDenied"}}, "PutMetricData")

    monkeypatch.setattr(lambda_function.boto3, "client", lambda service: _Broken())
    result = lambda_function.lambda_handler({}, _Ctx())
    assert result["statusCode"] == 200


# ---------------------------------------------------------------------------
# ENC-TSK-T38 -- io.refresh-router source path (BRD DOC-103CEC1106EE R-Q3, D-15).
#
# A router event is an on-demand refresh. It must rebuild exactly the grain the
# most recent 06:00 UTC schedule slot built (never the wall-clock day -- the
# ENC-TSK-O80 class) and must never publish MartLastSuccess (the ENC-ISS-665
# class). The scheduled path is asserted unchanged alongside.
# ---------------------------------------------------------------------------

ROUTER = "io.refresh-router"


def _utc(*args):
    return datetime(*args, tzinfo=timezone.utc)


@pytest.mark.parametrize(
    "now,expected",
    [
        # just before / at / just after the 06:00 UTC slot
        (_utc(2026, 12, 20, 5, 59, 59), date(2026, 12, 19)),
        (_utc(2026, 12, 20, 5, 59, 59, 999999), date(2026, 12, 19)),
        (_utc(2026, 12, 20, 6, 0, 0), date(2026, 12, 20)),
        (_utc(2026, 12, 20, 6, 0, 1), date(2026, 12, 20)),
        # just after midnight UTC: wall clock is a day AHEAD of the last slot
        (_utc(2026, 12, 20, 0, 0, 0), date(2026, 12, 19)),
        (_utc(2026, 12, 20, 0, 0, 1), date(2026, 12, 19)),
        (_utc(2026, 12, 20, 0, 12, 0), date(2026, 12, 19)),
        # the rest of the day after the slot, up to the last second
        (_utc(2026, 12, 20, 12, 0, 0), date(2026, 12, 20)),
        (_utc(2026, 12, 20, 23, 59, 59), date(2026, 12, 20)),
        # month, year and leap-day boundaries
        (_utc(2026, 1, 1, 0, 30, 0), date(2025, 12, 31)),
        (_utc(2026, 3, 1, 3, 0, 0), date(2026, 2, 28)),
        (_utc(2028, 3, 1, 3, 0, 0), date(2028, 2, 29)),
    ],
)
def test_last_scheduled_slot_day(now, expected):
    assert lambda_function._last_scheduled_slot_day(now) == expected


def test_last_scheduled_slot_day_normalises_non_utc_input():
    # 23:30 on the 19th in UTC-8 is 07:30 UTC on the 20th: slot date is the 20th.
    pacific = timezone(timedelta(hours=-8))
    assert lambda_function._last_scheduled_slot_day(
        datetime(2026, 12, 19, 23, 30, tzinfo=pacific)
    ) == date(2026, 12, 20)
    # 22:00 on the 19th in UTC-8 is 06:00 UTC on the 20th exactly: the 20th.
    assert lambda_function._last_scheduled_slot_day(
        datetime(2026, 12, 19, 22, 0, tzinfo=pacific)
    ) == date(2026, 12, 20)
    # 21:59:59 on the 19th in UTC-8 is 05:59:59 UTC on the 20th: the 19th.
    assert lambda_function._last_scheduled_slot_day(
        datetime(2026, 12, 19, 21, 59, 59, tzinfo=pacific)
    ) == date(2026, 12, 19)


def test_last_scheduled_slot_day_rejects_naive_datetimes():
    with pytest.raises(ValueError):
        lambda_function._last_scheduled_slot_day(datetime(2026, 12, 20, 12, 0, 0))


def test_slot_day_matches_what_the_scheduled_path_builds():
    """The router default must equal the last_day a scheduled firing used.

    Gamma: Scheduler input pins the intended fire time. Production: a bare Rule
    event falls through to write_timestamp.date() at the fire time. Both are the
    date of the 06:00 UTC slot, and a router rerun at any later moment before
    the next slot must name that same date.
    """
    fire = _utc(2026, 12, 20, 6, 0, 0)
    gamma_last_day = lambda_function._parse_last_day("2026-12-20T06:00:00Z")
    prod_last_day = fire.date()
    assert gamma_last_day == prod_last_day == date(2026, 12, 20)
    # any instant from this slot up to (not including) the next one
    for offset in (timedelta(0), timedelta(seconds=1), timedelta(hours=17, minutes=59), timedelta(hours=23, minutes=59, seconds=59)):
        assert lambda_function._last_scheduled_slot_day(fire + offset) == gamma_last_day


@pytest.fixture
def refresh_spy(monkeypatch):
    """Stub refresh_mart; record the kwargs the handler passed it."""
    calls = []

    class _Result:
        def as_dict(self):
            return _summary()

    def _refresh(**kwargs):
        calls.append(kwargs)
        return _Result()

    monkeypatch.setattr(lambda_function, "refresh_mart", _refresh)
    return calls


def _freeze(monkeypatch, now):
    monkeypatch.setattr(lambda_function, "_utc_now", lambda: now)


@pytest.mark.parametrize(
    "now,expected",
    [
        (_utc(2026, 12, 20, 5, 59, 59), date(2026, 12, 19)),
        (_utc(2026, 12, 20, 6, 0, 1), date(2026, 12, 20)),
        (_utc(2026, 12, 20, 0, 0, 1), date(2026, 12, 19)),
    ],
)
def test_router_event_without_last_day_pins_to_the_last_slot(monkeypatch, refresh_spy, heartbeat_spy, now, expected):
    _freeze(monkeypatch, now)
    lambda_function.lambda_handler({"source": ROUTER}, _Ctx())

    assert len(refresh_spy) == 1
    assert refresh_spy[0]["last_day"] == expected
    # and never the wall-clock day when that differs (the O80 class)
    if expected != now.date():
        assert refresh_spy[0]["last_day"] != now.date()


def test_router_event_with_explicit_last_day_keeps_it(monkeypatch, refresh_spy, heartbeat_spy):
    _freeze(monkeypatch, _utc(2026, 12, 20, 12, 0, 0))
    lambda_function.lambda_handler({"source": ROUTER, "last_day": "2026-12-01"}, _Ctx())
    assert refresh_spy[0]["last_day"] == date(2026, 12, 1)


def test_router_event_passes_tables_and_dry_run_through(monkeypatch, refresh_spy, heartbeat_spy):
    _freeze(monkeypatch, _utc(2026, 12, 20, 12, 0, 0))
    lambda_function.lambda_handler(
        {"source": ROUTER, "tables": ["dim_record"], "dry_run": True}, _Ctx()
    )
    assert refresh_spy[0]["tables"] == ["dim_record"]
    assert refresh_spy[0]["dry_run"] is True


def test_router_run_writes_its_tables_but_publishes_no_heartbeat(monkeypatch, refresh_spy, heartbeat_spy):
    _freeze(monkeypatch, _utc(2026, 12, 20, 12, 0, 0))
    result = lambda_function.lambda_handler({"source": ROUTER}, _Ctx())

    assert len(refresh_spy) == 1  # refresh ran (writes its tables)
    assert refresh_spy[0]["dry_run"] is False
    assert result["statusCode"] == 200
    assert result["body"]["full_refresh_violations"] == []
    assert heartbeat_spy.calls == []  # no put_metric_data at all


def test_router_run_logs_why_the_heartbeat_was_skipped(monkeypatch, refresh_spy, heartbeat_spy, caplog):
    _freeze(monkeypatch, _utc(2026, 12, 20, 12, 0, 0))
    with caplog.at_level("INFO"):
        lambda_function.lambda_handler({"source": ROUTER}, _Ctx())
    assert any("heartbeat skipped" in r.getMessage() and ROUTER in r.getMessage() for r in caplog.records)


def test_scheduled_run_still_publishes_the_heartbeat(monkeypatch, refresh_spy, heartbeat_spy):
    """Control: same stubs, no router source -> exactly one MartLastSuccess."""
    lambda_function.lambda_handler({}, _Ctx())
    assert len(heartbeat_spy.calls) == 1
    assert heartbeat_spy.calls[0]["MetricData"][0]["MetricName"] == "MartLastSuccess"


@pytest.mark.parametrize(
    "event",
    [
        {"source": "aws.events"},  # bare EventBridge Rule (production schedule)
        {"source": "aws.scheduler", "last_day": "2026-12-20T06:00:00Z"},
        {"last_day": "2026-12-20T06:00:00Z"},  # gamma Scheduler Target.Input
        {"source": "io.refresh-router.lookalike"},
        {"source": "IO.REFRESH-ROUTER"},
        {"source": ["io.refresh-router"]},
        {"detail": {"source": "io.refresh-router"}},
    ],
)
def test_only_the_exact_router_source_gets_router_behaviour(monkeypatch, refresh_spy, heartbeat_spy, event):
    _freeze(monkeypatch, _utc(2026, 12, 20, 0, 12, 0))
    lambda_function.lambda_handler(event, _Ctx())

    assert len(heartbeat_spy.calls) == 1  # scheduled behaviour: heartbeat published
    expected = lambda_function._parse_last_day(event.get("last_day"))
    # scheduled path is untouched: no slot resolution, last_day is only what the event pinned
    assert refresh_spy[0]["last_day"] == expected


def test_scheduled_events_are_passed_through_exactly_as_before(monkeypatch, refresh_spy, heartbeat_spy):
    _freeze(monkeypatch, _utc(2026, 12, 20, 0, 12, 0))  # would resolve to the 19th if (wrongly) applied
    lambda_function.lambda_handler({"last_day": "2026-12-20T06:00:00Z"}, _Ctx())
    assert refresh_spy[0] == {"tables": None, "last_day": date(2026, 12, 20), "dry_run": False}
    lambda_function.lambda_handler({}, _Ctx())
    assert refresh_spy[1] == {"tables": None, "last_day": None, "dry_run": False}


def test_router_event_that_raises_still_fails_loudly(monkeypatch, heartbeat_spy):
    _freeze(monkeypatch, _utc(2026, 12, 20, 12, 0, 0))

    def _boom(**kwargs):
        raise RuntimeError("StorageWriteError")

    monkeypatch.setattr(lambda_function, "refresh_mart", _boom)
    with pytest.raises(RuntimeError):
        lambda_function.lambda_handler({"source": ROUTER}, _Ctx())
    assert heartbeat_spy.calls == []
