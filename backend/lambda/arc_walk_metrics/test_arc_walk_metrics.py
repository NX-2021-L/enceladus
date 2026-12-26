"""Tests for ENC-TSK-H86 / ENC-FTR-111 Phase 1 (T5) — arc_walk_metrics convergence probe + telemetry.

Pure-function coverage (no AWS): the Phase-1 mechanical-leg model, the convergence-distance probe
(including the opt_out parking exclusion and the ruling O-2 deploy_policy gate), the governed
history-marker parser, the aggregate, and the CloudWatch MetricData builder.

Runs standalone (python3 test_arc_walk_metrics.py) or under pytest.
"""

import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import lambda_function as m  # noqa: E402


# ---------------------------------------------------------------------------
# Mechanical-leg model + convergence distance
# ---------------------------------------------------------------------------
def test_mechanical_next_legs():
    assert m._mechanical_next("github_pr_deploy", "merged-main", "ci_triggered") == "deploy-init"
    assert m._mechanical_next("lambda_deploy", "merged-main", "ci_triggered") == "deploy-init"
    assert m._mechanical_next("web_deploy", "merged-main", "ci_triggered") == "deploy-init"
    assert m._mechanical_next("code_only", "merged-main", "manual") == "closed"  # code_only ignores policy
    # ruling O-2: manual deploy policy blocks deploy-init.
    assert m._mechanical_next("github_pr_deploy", "merged-main", "manual") is None
    # No mechanical leg out of these.
    assert m._mechanical_next("github_pr_deploy", "deploy-init", "ci_triggered") is None
    assert m._mechanical_next("github_pr_deploy", "coding-complete", "ci_triggered") is None
    assert m._mechanical_next("no_code", "merged-main", "ci_triggered") is None
    assert m._mechanical_next("github_pr_deploy", "deploy-success", "ci_triggered") is None


def test_convergence_distance():
    # Deploy arc at merged-main on a ci_triggered project is exactly one mechanical gate short.
    assert m.convergence_distance("github_pr_deploy", "merged-main", "ci_triggered", False) == 1
    assert m.convergence_distance("code_only", "merged-main", "ci_triggered", False) == 1
    # Manual project: deploy-init is not mechanical -> 0.
    assert m.convergence_distance("github_pr_deploy", "merged-main", "manual", False) == 0
    # Opt-out parks the record -> excluded from backlog regardless of available leg.
    assert m.convergence_distance("github_pr_deploy", "merged-main", "ci_triggered", True) == 0
    # No mechanical leg available.
    assert m.convergence_distance("github_pr_deploy", "deploy-success", "ci_triggered", False) == 0
    assert m.convergence_distance("no_code", "merged-main", "ci_triggered", False) == 0


# ---------------------------------------------------------------------------
# History marker parsing
# ---------------------------------------------------------------------------
def test_extract_gate_class():
    desc = "[ARC-WALKER][AUTO-ADVANCE] merged-main -> deploy-init (gate_class=mechanical, trigger=sync, matrix_version=1). ..."
    assert m._extract_gate_class(desc) == "mechanical"
    assert m._extract_gate_class("no marker here") is None


def test_parse_history_counts():
    history = [
        {"description": "[ARC-WALKER][AUTO-ADVANCE] merged-main -> deploy-init (gate_class=mechanical, trigger=sync, matrix_version=1)."},
        {"description": "[ARC-WALKER][AUTO-ADVANCE] merged-main -> closed (gate_class=mechanical, trigger=sync)."},
        {"description": "[ARC-WALKER][OPT-OUT-LATCH] auto_walk_opt_out latched true: human io ..."},
        {"description": "[ARC-WALKER][OPT-OUT-SET] auto_walk_opt_out latched true by io."},
        {"description": "[ARC-WALKER][OPT-OUT-CLEAR] auto_walk_opt_out cleared (set false) by io."},
        {"description": "Field 'priority' set to 'P2'"},
    ]
    counts = m.parse_history_arc_walk_counts(history)
    assert counts["auto_advances_by_gate_class"] == {"mechanical": 2}
    assert counts["opt_out_latch"] == 2  # LATCH + SET
    assert counts["opt_out_clear"] == 1


def test_parse_history_empty():
    counts = m.parse_history_arc_walk_counts([])
    assert counts == {"auto_advances_by_gate_class": {}, "opt_out_latch": 0, "opt_out_clear": 0}


# ---------------------------------------------------------------------------
# Aggregate
# ---------------------------------------------------------------------------
def _policy_ci(_pid):
    return "ci_triggered"


def test_aggregate_full():
    records = [
        # backlog: deploy arc at merged-main, ci project, not opted out -> 1 gate short.
        {"record_type": "task", "status": "merged-main", "transition_type": "github_pr_deploy",
         "checkout_transition_type": "github_pr_deploy", "auto_walk_opt_out": False,
         "project_id": "enceladus", "history": [
             {"description": "[ARC-WALKER][AUTO-ADVANCE] x -> y (gate_class=mechanical, trigger=sync)."}]},
        # code_only at merged-main -> backlog + 1.
        {"record_type": "task", "status": "merged-main", "transition_type": "code_only",
         "checkout_transition_type": "code_only", "auto_walk_opt_out": False,
         "project_id": "enceladus", "history": []},
        # opted-out at merged-main -> NOT backlog, but counts as latched record.
        {"record_type": "task", "status": "merged-main", "transition_type": "github_pr_deploy",
         "checkout_transition_type": "github_pr_deploy", "auto_walk_opt_out": True,
         "project_id": "enceladus", "history": [
             {"description": "[ARC-WALKER][OPT-OUT-LATCH] latched"},
             {"description": "[ARC-WALKER][OPT-OUT-CLEAR] cleared"}]},
        # not a task -> history still counted, but no convergence contribution.
        {"record_type": "feature", "status": "in-progress", "transition_type": "github_pr_deploy",
         "checkout_transition_type": "", "auto_walk_opt_out": False,
         "project_id": "enceladus", "history": []},
        # task already at deploy-init -> no mechanical leg, no backlog.
        {"record_type": "task", "status": "deploy-init", "transition_type": "github_pr_deploy",
         "checkout_transition_type": "github_pr_deploy", "auto_walk_opt_out": False,
         "project_id": "enceladus", "history": []},
    ]
    agg = m.aggregate(records, _policy_ci)
    assert agg["convergence_backlog_records"] == 2
    assert agg["convergence_gates_short"] == 2
    assert agg["opt_out_latched_records"] == 1
    assert agg["auto_advances_by_gate_class"] == {"mechanical": 1}
    assert agg["opt_out_latch_events"] == 1
    assert agg["opt_out_clear_events"] == 1
    assert agg["tasks_scanned"] == 4
    assert agg["records_scanned"] == 5


def test_aggregate_respects_manual_policy():
    records = [
        {"record_type": "task", "status": "merged-main", "transition_type": "github_pr_deploy",
         "checkout_transition_type": "github_pr_deploy", "auto_walk_opt_out": False,
         "project_id": "manualproj", "history": []},
    ]
    agg = m.aggregate(records, lambda _pid: "manual")
    assert agg["convergence_backlog_records"] == 0
    assert agg["convergence_gates_short"] == 0


# ---------------------------------------------------------------------------
# MetricData builder
# ---------------------------------------------------------------------------
def test_build_metric_data():
    agg = {
        "convergence_backlog_records": 2, "convergence_gates_short": 3,
        "opt_out_latched_records": 1, "opt_out_latch_events": 4, "opt_out_clear_events": 1,
        "auto_advances_by_gate_class": {"mechanical": 5},
    }
    now = datetime(2026, 6, 30, tzinfo=timezone.utc)
    data = m.build_metric_data(agg, "enceladus", now)
    names = {d["MetricName"] for d in data}
    assert {"ConvergenceBacklog", "ConvergenceGatesShort", "OptOutLatchedRecords",
            "OptOutLatchEvents", "OptOutClearEvents", "ArcWalkAutoAdvances"} == names
    backlog = next(d for d in data if d["MetricName"] == "ConvergenceBacklog")
    assert backlog["Value"] == 2.0
    assert backlog["Dimensions"] == [{"Name": "ProjectId", "Value": "enceladus"}]
    adv = next(d for d in data if d["MetricName"] == "ArcWalkAutoAdvances")
    assert {"Name": "GateClass", "Value": "mechanical"} in adv["Dimensions"]
    assert adv["Value"] == 5.0


if __name__ == "__main__":
    fns = [g for n, g in sorted(globals().items()) if n.startswith("test_") and callable(g)]
    failed = 0
    for fn in fns:
        try:
            fn()
            print(f"PASS {fn.__name__}")
        except AssertionError as e:
            failed += 1
            print(f"FAIL {fn.__name__}: {e}")
        except Exception as e:  # noqa: BLE001
            failed += 1
            print(f"ERROR {fn.__name__}: {type(e).__name__}: {e}")
    print(f"\n{len(fns) - failed}/{len(fns)} passed")
    sys.exit(1 if failed else 0)


# ---------------------------------------------------------------------------
# ENC-TSK-T76 / U45-0A: seeded incremental read vs the legacy scan
# ---------------------------------------------------------------------------
import copy  # noqa: E402
import json  # noqa: E402
from datetime import timedelta  # noqa: E402

import pytest  # noqa: E402

T0 = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _h(minutes, desc):
    return {"description": desc, "timestamp": _iso(T0 + timedelta(minutes=minutes))}


ADV = "[ARC-WALKER][AUTO-ADVANCE] merged-main -> deploy-init (gate_class=mechanical, trigger=sync)"
ADV2 = "[ARC-WALKER][AUTO-ADVANCE] x -> y (gate_class=judgment, trigger=sync)"


def _rec(rid, minutes, **kw):
    r = {"record_id": rid, "project_id": "enceladus", "record_type": "task", "status": "open",
         "transition_type": "github_pr_deploy", "checkout_transition_type": "",
         "auto_walk_opt_out": False, "history": [], "updated_at": _iso(T0 + timedelta(minutes=minutes))}
    r.update(kw)
    return r


def _fixture():
    return [
        _rec("T-1", 1, status="merged-main", history=[_h(1, ADV), _h(2, ADV)]),
        _rec("T-2", 2, status="merged-main", transition_type="code_only", history=[_h(2, ADV2)]),
        _rec("T-3", 3, status="merged-main", auto_walk_opt_out=True,
             history=[_h(3, "[ARC-WALKER][OPT-OUT-LATCH] x")]),
        _rec("T-4", 4, history=[_h(4, "[ARC-WALKER][OPT-OUT-SET]"), _h(5, "[ARC-WALKER][OPT-OUT-CLEAR]")]),
        _rec("I-1", 5, record_type="issue", status="merged-main", history=[_h(5, ADV)]),
        _rec("T-5", 6, status="merged-main", project_id="other"),
    ]


def _policy(pid):
    return "manual" if pid == "other" else "ci_triggered"


_KEYS = ("convergence_backlog_records", "convergence_gates_short", "opt_out_latched_records",
         "auto_advances_by_gate_class", "opt_out_latch_events", "opt_out_clear_events")


def _six(agg):
    return {k: agg[k] for k in _KEYS}


class FakeWorld:
    """In-memory stand-ins for the AWS helpers; counts how many full scans happen."""

    def __init__(self, records):
        self.records = {_k(r): copy.deepcopy(r) for r in records}
        self.state = None
        self.scans = 0
        self.batch_keys = 0

    def install(self, monkeypatch):
        def scan():
            self.scans += 1
            return [("RAW", copy.deepcopy(r)) for r in self.records.values()]
        monkeypatch.setattr(m, "_scan_tracker", scan)
        monkeypatch.setattr(m, "_deser_records", lambda items: [r for _t, r in items])

        def changed(since, _max):
            return [k for k, r in self.records.items() if r["updated_at"] >= since]
        monkeypatch.setattr(m, "_changed_keys", changed)

        def bget(keys):
            self.batch_keys += len(keys)
            return [("RAW", copy.deepcopy(self.records[k])) for k in keys]
        monkeypatch.setattr(m, "_batch_get", bget)

        def rs():
            return copy.deepcopy(self.state)
        monkeypatch.setattr(m, "_read_state", rs)

        def ws(state, _now):
            self.state = json.loads(json.dumps(state))
        monkeypatch.setattr(m, "_write_state", ws)


def _seed(world, now):
    """What the operator's tool writes: the module's own count of a copy of the table."""
    watermark = now - timedelta(seconds=120)
    records = copy.deepcopy(list(world.records.values()))
    agg = m.aggregate(records, _policy, upto=watermark)
    world.state = json.loads(json.dumps(m._build_state(records, agg, watermark, now)))
    return agg


def _k(r):
    return f"{r['project_id']}#{r['record_id']}"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in ("ARC_WALK_LEGACY_SCAN", "ARC_WALK_SETTLE_SECONDS", "ARC_WALK_MAX_DELTA"):
        monkeypatch.delenv(name, raising=False)


def test_seeded_path_equals_legacy_scan_on_fixture(monkeypatch):
    world = FakeWorld(_fixture())
    world.install(monkeypatch)
    legacy = m.aggregate(world.records.values(), _policy)
    assert legacy["convergence_backlog_records"] == 2 and legacy["opt_out_latched_records"] == 1
    assert _six(_seed(world, T0 + timedelta(hours=1))) == _six(legacy)
    agg, mode = m.compute_agg(T0 + timedelta(hours=2), _policy)        # nothing changed
    assert mode == "incremental" and _six(agg) == _six(legacy)
    assert world.scans == 0


def test_incremental_tracks_changes_exactly_like_a_fresh_scan(monkeypatch):
    world = FakeWorld(_fixture())
    world.install(monkeypatch)
    _seed(world, T0 + timedelta(hours=1))
    # between runs: T-1 gains an advance and leaves merged-main, T-3 clears its latch, T-6 appears
    t1 = T0 + timedelta(hours=1, minutes=10)
    r1 = world.records["enceladus#T-1"]
    r1["status"] = "deploy-init"
    r1["history"].append({"description": ADV, "timestamp": _iso(t1)})
    r1["updated_at"] = _iso(t1)
    r3 = world.records["enceladus#T-3"]
    r3["auto_walk_opt_out"] = False
    r3["history"].append({"description": "[ARC-WALKER][OPT-OUT-CLEAR]", "timestamp": _iso(t1)})
    r3["updated_at"] = _iso(t1)
    new = _rec("T-6", 0, status="merged-main")
    new["updated_at"] = _iso(t1)
    new["history"] = [{"description": ADV2, "timestamp": _iso(t1)}]
    world.records[_k(new)] = new
    scans_before = world.scans
    agg, mode = m.compute_agg(T0 + timedelta(hours=2), _policy)
    assert mode == "incremental" and world.scans == scans_before
    assert world.batch_keys == 3                      # only the three changed records were read
    assert _six(agg) == _six(m.aggregate(world.records.values(), _policy))
    # a repeat run with no change must not double count
    agg_again, _ = m.compute_agg(T0 + timedelta(hours=3), _policy)
    assert _six(agg_again) == _six(agg)


def test_policy_change_moves_backlog_without_a_rescan(monkeypatch):
    world = FakeWorld(_fixture())
    world.install(monkeypatch)
    _seed(world, T0 + timedelta(hours=1))
    agg, _ = m.compute_agg(T0 + timedelta(hours=2), lambda pid: "manual")
    assert agg["convergence_backlog_records"] == 1    # only the code_only task


def test_history_inside_settle_window_counted_exactly_once(monkeypatch):
    world = FakeWorld(_fixture())
    world.install(monkeypatch)
    now = T0 + timedelta(hours=1)
    late = world.records["enceladus#T-2"]
    late["history"].append({"description": ADV2, "timestamp": _iso(now - timedelta(seconds=30))})
    late["updated_at"] = _iso(now - timedelta(seconds=30))
    _seed(world, now)                                 # that entry is newer than the watermark
    agg, _ = m.compute_agg(now + timedelta(hours=1), _policy)
    assert _six(agg) == _six(m.aggregate(world.records.values(), _policy))


def test_legacy_flag_scans_every_time_and_never_touches_state(monkeypatch):
    world = FakeWorld(_fixture())
    world.install(monkeypatch)
    monkeypatch.setattr(m, "_read_state", lambda: pytest.fail("state read in legacy mode"))
    monkeypatch.setattr(m, "_write_state", lambda *a: pytest.fail("state write in legacy mode"))
    monkeypatch.setenv("ARC_WALK_LEGACY_SCAN", "1")
    for i in range(2):
        agg, mode = m.compute_agg(T0 + timedelta(hours=i + 1), _policy)
        assert mode == "legacy"
        assert _six(agg) == _six(m.aggregate(world.records.values(), _policy))
    assert world.scans == 2


def _must_fail_without_scan_or_publish(world, monkeypatch, match):
    monkeypatch.setattr(m, "_get_cw", lambda: pytest.fail("published after a failure"))
    monkeypatch.setattr(m, "_DeployPolicyResolver", lambda: _policy)
    before = copy.deepcopy(world.state)
    with pytest.raises(Exception, match=match):
        m.handler({}, None)
    assert world.scans == 0 and world.state == before


def test_missing_state_row_fails_the_run(monkeypatch):
    world = FakeWorld(_fixture())
    world.install(monkeypatch)
    _must_fail_without_scan_or_publish(world, monkeypatch, "seed it")


def test_state_read_error_fails_the_run(monkeypatch):
    world = FakeWorld(_fixture())
    world.install(monkeypatch)

    def boom():
        raise RuntimeError("AccessDenied")
    monkeypatch.setattr(m, "_read_state", boom)
    _must_fail_without_scan_or_publish(world, monkeypatch, "AccessDenied")


def test_too_many_changed_records_fails_the_run(monkeypatch):
    world = FakeWorld(_fixture())
    world.install(monkeypatch)
    _seed(world, T0 + timedelta(hours=1))

    def over(_since, _max):
        raise OverflowError("6000 changed records exceeds max delta 5000")
    monkeypatch.setattr(m, "_changed_keys", over)
    _must_fail_without_scan_or_publish(world, monkeypatch, "max delta")


def test_old_seed_is_not_reseeded_by_a_scan(monkeypatch):
    world = FakeWorld(_fixture())
    world.install(monkeypatch)
    _seed(world, T0 + timedelta(hours=1))
    assert m.compute_agg(T0 + timedelta(days=60), _policy)[1] == "incremental"
    assert world.scans == 0


def test_default_is_new_path_flag_unset(monkeypatch):
    assert m._legacy_mode() is False
    monkeypatch.setenv("ARC_WALK_LEGACY_SCAN", "0")
    assert m._legacy_mode() is False
    monkeypatch.setenv("ARC_WALK_LEGACY_SCAN", "1")
    assert m._legacy_mode() is True
