"""ENC-TSK-U76: the required workflow checks of a task's components at merged-main.

The rules are tested on required_checks.judge with fakes; the wiring through the real lambda_handler with the
world of fakes of test_scope_gate_u27.py.

Run: python3 -m pytest test_required_checks_u76.py -q
"""

from __future__ import annotations

import threading
import time

import pytest

import required_checks as rc
from test_scope_gate_u27 import (  # noqa: F401  (world and root_logger_at_warning are fixtures)
    COMPONENTS, REPO, envelope, lf, root_logger_at_warning, world,
)

HEAD = "a" * 40
FLOW = ".github/workflows/design-fidelity.yml"
ENTRY = f"{REPO}:{FLOW}"


def run(conclusion="success", **over):
    return {"id": 5, "run_number": 1, "run_attempt": 1, "path": FLOW, "event": "pull_request", "head_sha": HEAD,
            "status": "completed", "conclusion": conclusion, "html_url": "https://github.com/x/runs/5", **over}


def deps(rows=None, runs=(), status=200, component_error=None, total=None):
    rows = {"comp-ui": {"required_checks": [ENTRY]}} if rows is None else rows
    calls = []

    def component(cid):
        if component_error:
            raise component_error
        return rows.get(cid)

    def github(repo, path, timeout):
        calls.append(path)
        if "/pulls/" in path:
            return status, {"head": {"sha": HEAD}}
        return status, {"workflow_runs": list(runs), "total_count": len(runs) if total is None else total}

    made = rc.Deps(component=component, github=github)
    made.calls = calls
    return made


VERDICT = {"result": "pass", "owners": {"comp-ui": 2}}
TASK = {"checkout_components": ["comp-ui"]}


@pytest.fixture
def enforce(monkeypatch):
    monkeypatch.setenv(rc.MODE_ENV, "enforce")


def judged(made, task=TASK, verdict=VERDICT):
    return rc.judge(made, task, verdict, REPO, 7)


def test_a_successful_run_passes_and_keeps_the_run(enforce):
    refusal, record = judged(deps(runs=[run()]))
    assert refusal is None and record["result"] == "pass" and record["head_sha"] == HEAD
    assert record["checks"][0]["run_id"] == 5 and "runs/5" in rc.note(record)


@pytest.mark.parametrize("runs,said", [
    ([], "missing"),
    ([run("skipped")], "skipped"),
    ([run("neutral")], "neutral"),
    ([run("failure")], "failure"),
    ([run(None, status="in_progress")], "in_progress"),
    ([run(head_sha="b" * 40)], "missing"),
    ([run(event="push")], "missing"),
    ([run(path=".github/workflows/other.yml")], "missing"),
    ([run(), run("failure", id=6, run_number=2)], "failure"),
])
def test_anything_but_a_successful_newest_run_refuses(enforce, runs, said):
    refusal, record = judged(deps(runs=runs))
    assert (refusal["status"], refusal["code"]) == (409, rc.REFUSED) and record["checks"][0]["result"] == said


def test_a_ref_after_the_run_path_is_cut(enforce):
    assert judged(deps(runs=[run(path=f"{FLOW}@refs/heads/x")]))[0] is None


@pytest.mark.parametrize("broken", [
    dict(component_error=RuntimeError("down")),
    dict(status=500),
    dict(runs=[run()], total=9999),
    dict(rows={"comp-ui": {"required_checks": ["not a workflow"]}}),
])
def test_what_cannot_be_read_refuses_in_enforce(enforce, broken):
    refusal, _ = judged(deps(**broken))
    assert (refusal["status"], refusal["code"]) == (503, rc.UNREADABLE)


def test_the_owners_of_changed_files_count_even_when_not_pinned(enforce):
    refusal, _ = judged(deps(), task={"checkout_components": ["comp-api"], "components": []})
    assert refusal["code"] == rc.REFUSED


def test_the_tasks_current_components_do_not_count(enforce):
    made = deps()
    refusal, record = judged(made, task={"checkout_components": ["comp-api"], "components": ["comp-ui"]},
                             verdict={"result": "pass", "owners": {"comp-api": 1}})
    assert refusal is None and record is None and made.calls == []


def unknown(rows, claimants, runs=(run(),)):
    made = deps(rows=rows, runs=runs)
    made.manifest = lambda repo: list(claimants)
    return judged(made, task={"checkout_components": []}, verdict=None)


def test_with_no_verdict_and_no_claimant_naming_a_check_the_task_passes(enforce):
    assert unknown({"comp-x": {}}, ["comp-x", "comp-gone"]) == (None, None)


def test_with_no_verdict_a_claimants_failed_check_refuses_and_says_why(enforce):
    refusal, record = unknown({"comp-ui": {"required_checks": [ENTRY]}}, ["comp-ui"], (run("failure"),))
    assert refusal["code"] == rc.REFUSED and "owners of the changed files are not known" in refusal["message"]
    assert record["owners"] == "unknown"
    assert unknown({"comp-ui": {"required_checks": [ENTRY]}}, ["comp-ui"])[0] is None


@pytest.mark.parametrize("broken", ["manifest", "row"])
def test_with_no_verdict_what_cannot_be_read_answers_503(enforce, broken):
    def fail(_):
        raise RuntimeError("down")

    made = deps()
    made.manifest = fail if broken == "manifest" else (lambda repo: ["comp-ui"])
    if broken == "row":
        made.component = fail
    refusal, _ = judged(made, task={"checkout_components": []}, verdict=None)
    assert (refusal["status"], refusal["code"]) == (503, rc.UNREADABLE)


def test_the_service_reads_the_claimants_from_the_stored_manifest(world):
    w = world("observe")
    assert lf._required_checks_deps().manifest(REPO.upper()) == sorted(
        {cid for cid, (_, claims, *_more) in COMPONENTS.items() if any(c.startswith(REPO + ":") for c in claims)})
    assert lf._required_checks_deps().manifest("example-org/none") == []


def test_entries_of_another_repository_do_not_count(enforce):
    made = deps(rows={"comp-ui": {"required_checks": [f"other/repo:{FLOW}"]}})
    assert judged(made) == (None, None) and made.calls == []


def test_a_component_without_the_field_is_unaffected(enforce):
    made = deps(rows={"comp-ui": {}})
    assert judged(made) == (None, None) and made.calls == []


@pytest.mark.parametrize("setting", [None, "observe", "nonsense"])
def test_observe_is_the_default_and_refuses_nothing(monkeypatch, setting):
    monkeypatch.delenv(rc.MODE_ENV, raising=False)
    if setting:
        monkeypatch.setenv(rc.MODE_ENV, setting)
    refusal, record = judged(deps())
    assert refusal is None and record["mode"] == "observe" and record["result"] == "fail"
    assert judged(deps(component_error=RuntimeError("down"))) == (None, None)


def test_both_results_are_logged_when_the_root_logger_drops_info(monkeypatch, caplog, root_logger_at_warning):
    monkeypatch.delenv(rc.MODE_ENV, raising=False)
    judged(deps())
    rc.judge_no_code(deps(), ["comp-ui"])
    lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("[REQUIRED-CHECKS] mode=observe result=fail")]
    assert len(lines) == 2 and f"code={rc.REFUSED}" in lines[0] and f"code={rc.NO_CODE} arc=no_code" in lines[1]


def test_off_reads_nothing(monkeypatch):
    monkeypatch.setenv(rc.MODE_ENV, "off")
    made = deps()
    assert judged(made) == (None, None) and made.calls == []


# ---------------------------------------------------------------------------
# Through the handler
# ---------------------------------------------------------------------------


def at_pr(w):
    w.ready("comp-a")
    assert w.committed(w.push({"a/one.py": "a2"}))[0] == 200
    assert w.advance("pr")[0] == 200
    w.merge(7)
    return w


def wire(monkeypatch, conclusion):
    """comp-a requires the workflow; its run on the merged head concluded ``conclusion``."""
    def github(repo, path, timeout):
        if "/pulls/" in path:
            return 200, {"head": {"sha": HEAD}}
        return 200, {"workflow_runs": [run(conclusion)], "total_count": 1}

    monkeypatch.setattr(lf, "_required_checks_deps", lambda: rc.Deps(
        component=lambda cid: {"required_checks": [ENTRY]} if cid == "comp-a" else None, github=github))


def test_merged_main_is_refused_and_writes_nothing(world, monkeypatch, enforce):
    w = at_pr(world("observe"))
    wire(monkeypatch, "skipped")
    before = len(w.patches), len(w.worklog)
    status, code, env = envelope(w.merged_main(7))
    assert (status, code) == (409, rc.REFUSED) and w.task["status"] == "pr"
    assert (len(w.patches), len(w.worklog)) == before
    assert env["details"]["checks"][0]["result"] == "skipped"


def test_merged_main_passes_and_the_run_is_kept_on_the_task(world, monkeypatch, enforce):
    w = at_pr(world("observe"))
    wire(monkeypatch, "success")
    status, body = w.merged_main(7)
    assert status == 200 and w.task["status"] == "merged-main" and body["required_checks"]["result"] == "pass"
    assert [t for t in w.worklog if "[REQUIRED-CHECKS]" in str(t) and "runs/5" in str(t)]


def test_observe_moves_the_task_and_says_it_would_have_refused(world, monkeypatch):
    monkeypatch.delenv(rc.MODE_ENV, raising=False)
    w = at_pr(world("observe"))
    wire(monkeypatch, "failure")
    status, body = w.merged_main(7)
    assert status == 200 and w.task["status"] == "merged-main" and body["required_checks"]["result"] == "fail"


def test_a_check_that_crashes_refuses_only_in_enforce(world, monkeypatch, enforce):
    w = at_pr(world("observe"))
    monkeypatch.setattr(lf, "_required_checks_deps", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    assert envelope(w.merged_main(7))[:2] == (503, rc.UNREADABLE)
    monkeypatch.setenv(rc.MODE_ENV, "observe")
    status, body = w.merged_main(7)
    assert status == 200 and "required_checks" not in body


# A no_code task (never reaches merged-main)
# ---------------------------------------------------------------------------


def listed(w, kind):
    """comp-a as a row of ``kind`` that lists the workflow, read by the service's own reader."""
    w.tables.put("component-registry", "comp-a", {
        "component_id": "comp-a", "lifecycle_status": "active", "category": "x", "required_transition_type": kind,
        "project_id": "enceladus", "required_checks": [ENTRY]})
    return w


@pytest.mark.parametrize("kind", ["documentation", "code", "external_deploy"])
def test_no_code_is_refused_at_checkout_whatever_the_component_requires(world, enforce, kind):
    w = listed(world(transition_type="no_code"), kind)
    status, code, _ = envelope(w.checkout("comp-a"))
    assert (status, code) == (409, rc.NO_CODE) and w.task["status"] == "open" and w.patches == []


def test_no_code_checked_out_before_enforce_cannot_advance(world, monkeypatch):
    monkeypatch.delenv(rc.MODE_ENV, raising=False)
    w = listed(world(transition_type="no_code"), "documentation")
    w.ready("comp-a")  # observe moves it
    monkeypatch.setenv(rc.MODE_ENV, "enforce")
    before = len(w.patches)
    assert envelope(w.close())[:2] == (409, rc.NO_CODE)
    w.task["components"] = ["comp-b"]  # the pinned list still counts
    assert envelope(w.close())[:2] == (409, rc.NO_CODE)
    assert len(w.patches) == before and w.task["status"] == "coding-complete"


@pytest.mark.parametrize("setting", [None, "observe", "off"])
def test_no_code_moves_unless_enforced(world, monkeypatch, setting):
    monkeypatch.delenv(rc.MODE_ENV, raising=False)
    if setting:
        monkeypatch.setenv(rc.MODE_ENV, setting)
    w = listed(world(transition_type="no_code"), "documentation")
    w.ready("comp-a")
    assert w.close()[0] == 200


def test_enforce_leaves_other_arcs_and_unlisted_components_alone(world, enforce):
    assert listed(world(), "code").checkout("comp-a")[0] == 200
    w = world(transition_type="no_code")
    w.tables.put("component-registry", "comp-a", {
        "component_id": "comp-a", "lifecycle_status": "active", "category": "x",
        "required_transition_type": "documentation", "project_id": "enceladus"})
    w.ready("comp-a")
    assert w.close()[0] == 200


def test_no_code_with_an_unreadable_row_refuses_only_in_enforce(monkeypatch, enforce):
    broken = deps(component_error=RuntimeError("down"))
    assert rc.judge_no_code(broken, ["comp-ui"])["code"] == rc.UNREADABLE
    monkeypatch.setenv(rc.MODE_ENV, "observe")
    assert rc.judge_no_code(broken, ["comp-ui"]) is None


@pytest.mark.parametrize("setting,refused_as", [("enforce", (503, rc.UNREADABLE)), ("observe", None)])
def test_no_code_does_not_wait_out_a_hanging_read(world, monkeypatch, setting, refused_as):
    monkeypatch.setenv(rc.MODE_ENV, setting)
    monkeypatch.setitem(rc.NO_CODE_SECONDS, setting, 0.1)
    never = threading.Event()
    monkeypatch.setattr(lf, "_required_checks_deps", lambda: rc.Deps(
        component=lambda cid: never.wait(5), github=None))
    w = world(transition_type="no_code")
    started = time.monotonic()
    answer = w.checkout("comp-a")
    never.set()
    assert time.monotonic() - started < 2
    if refused_as:
        assert envelope(answer)[:2] == refused_as
    else:
        assert answer[0] != 503


# The time limit (ENC-TSK-U87)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("left,limit", [(8.2, 0.2), (30.0, 0.3)])
def test_a_hanging_component_read_is_inside_the_time_limit(monkeypatch, enforce, left, limit):
    """Capped by the budget, and by the time left less the 8 seconds the handler keeps."""
    monkeypatch.setattr(rc, "BUDGET_SECONDS", 0.3)
    never = threading.Event()
    made = rc.Deps(component=lambda cid: never.wait(5), github=None, time_left=lambda: left)
    started = time.monotonic()
    refusal, record = judged(made)
    never.set()
    assert refusal["code"] == rc.UNREADABLE and record["result"] == "fail"
    assert limit - 0.05 <= time.monotonic() - started < limit + 0.5


def test_no_time_left_reads_nothing(enforce):
    read = []
    made = rc.Deps(component=read.append, github=None, time_left=lambda: 8.0)
    assert judged(made)[0]["code"] == rc.UNREADABLE
    assert rc.judge_no_code(made, ["comp-ui"])["code"] == rc.UNREADABLE
    assert read == []


def test_the_service_measures_the_time_left_from_the_start_of_the_request(monkeypatch):
    monkeypatch.setitem(lf._WA, "t0", lf.time.perf_counter() - 20.0)
    assert 9.0 < lf._required_checks_deps().time_left() <= 10.0
