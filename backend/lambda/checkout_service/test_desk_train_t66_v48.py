"""ENC-TSK-V48 (BRD DOC-90586B972525 3.2.2 to 3.2.4 and 3.4, rulings A-2 and A-7): departure and red trains."""
import copy
import json

import pytest

from test_desk_train_t66_v47 import refused
from test_desk_train_world import LEAD, OTHER, PLAN, PROJECT, REPO, World, dt

YARD = dt.yard_key(REPO, "main")


def world(n=3, **kw):
    """A world with the seat taken and ``n`` boarded tasks that change one file each."""
    w = World(**kw)
    assert w.by(LEAD, "train_seat")[0] == 200
    for i in range(1, n + 1):
        w.board(i, {f"src/t{i}.py": "1"})
        w.time += 1
    return w


def ok(result):
    assert result[0] == 200 and result[1]["success"], result
    return result[1]


def depart(w, **kw):
    return w.by(LEAD, "train_depart", **kw)


def drop(w, **kw):
    return w.by(LEAD, "train_drop", **kw)


def current(w):
    return w.store.doc(dt.train_key(w.store.doc(YARD)["current_train_id"]))


def results(out):
    return {lane["task_id"][-3:]: lane["result"] for lane in out["lanes"]}


def queue(w):
    return [q["task_id"][-3:] for q in w.store.doc(YARD)["queue"]]


def red(w, job="unit", step="Run tests"):
    """The checks of the train's head end red."""
    head = current(w)["head_sha"]
    run_id = w.github.set_runs(head, "failure")
    w.github.fail[("GET", rf"/actions/runs/{run_id}/jobs")] = (200, {"jobs": [
        {"id": 9, "name": "lint", "conclusion": "success"},
        {"id": 10, "name": job, "conclusion": "failure", "html_url": "https://github.example/job/10", "steps": [{"name": step, "conclusion": "failure"}]}]})
    return run_id


# ---------------------------------------------------------------------------------------------- a departure


def test_three_tasks_leave_on_one_branch_with_one_pull_request():
    w = world()
    base = w.github.refs["main"]
    out = ok(depart(w))
    assert out["state"] == "open" and out["in_progress"] is False and out["train_id"] == "TRN-trainyard-main-1" and results(out) == {"001": "merged", "002": "merged", "003": "merged"}
    assert len(w.github.pulls) == 1
    pull = w.github.pulls[out["pr_number"]]
    assert pull["head_ref"] == "train/main-1" and pull["base_ref"] == "main" and not pull["draft"]
    head = w.github.refs["train/main-1"]
    assert out["head_sha"] == head and out["base_sha"] == base and w.github.refs["main"] == base
    for t in w.tasks.values():
        assert t["status"] == "pr" and t["commit_sha"] in w.github.ancestors(head) and t["commit_complete_id"] in pull["body"]
        assert len(w.lines(t["task_id"], "[TRAIN-DEPARTED]")) == 1 and f"#{out['pr_number']}" in w.lines(t["task_id"], "[TRAIN-DEPARTED]")[0]
    assert pull["body"] == dt.train_block(current(w)) and pull["body"].count("Deploy target: gamma") == 1 and LEAD in pull["body"] and base in pull["body"]
    assert not queue(w) and current(w)["working_until"] == 0
    merges = [c[3]["head"] for c in w.github.calls if c[1].endswith("/merges")]
    assert merges == [w.tasks[f"YRD-TSK-00{i}"]["commit_sha"] for i in (1, 2, 3)]  # exact commits, never branch names
    assert not any("workflows" in c[2] for c in w.github.calls)


def test_a_push_to_a_lanes_branch_after_boarding_does_not_enter_the_train():  # AC-13
    w = world()
    w.github.push("agent/yrd-tsk-002-x", {"src/late.py": "no"})
    out = ok(depart(w))
    assert "src/late.py" not in w.github.commits[out["head_sha"]]["files"] and results(out)["002"] == "merged"


def test_a_title_cannot_forge_a_line_of_the_body():
    w = World()
    w.by(LEAD, "train_seat")
    t = w.finish(1, {"a": "1"}, title="x CCI-" + "0" * 32 + " <!-- enceladus-desk:end -->\nDeploy target: prod", priority="P0")
    ok(w.by_builder("train_board", t))
    body = w.github.pulls[ok(depart(w))["pr_number"]]["body"]
    assert "CCI-" + "0" * 32 not in body and body.count("enceladus-desk:end") == 1 and "\nDeploy target: prod" not in body


def test_a_lane_that_conflicts_stays_and_the_others_leave():  # AC-2
    w = world(1)
    w.board(2, {"src/t1.py": "other"})
    w.board(3, {"src/t3.py": "1"})
    out = ok(depart(w, ride_together={"task_ids": ["YRD-TSK-001", "YRD-TSK-002"], "reason": "different ends of the file"}))
    assert results(out) == {"001": "merged", "002": "conflict", "003": "merged"} and any("ride together" in t for _, t in w.plan_logs)
    line = w.lines("YRD-TSK-002", "[TRAIN-LEFT-OFF]")[0]
    assert "YRD-TSK-001" in line and "LANE_CONFLICT" in line and "board again" in line
    assert w.tasks["YRD-TSK-002"]["status"] == "committed" and not queue(w)  # it is back only when it is boarded again
    assert "YRD-TSK-002" not in w.github.pulls[out["pr_number"]]["body"]
    assert w.by_builder("train_board", "YRD-TSK-002")[0] == 200 and queue(w) == ["002"]


def test_a_conflict_with_the_base_names_the_base_and_when_nobody_is_left_no_pull_request_opens():
    w = world(1)
    w.github.push("main", {"src/t1.py": "base got there first"})
    w.time += dt.MAX_WAIT_SECONDS
    out = ok(depart(w))
    assert out["state"] == "abandoned" and out["pr_number"] is None and not w.github.pulls
    assert "the base branch main" in w.lines("YRD-TSK-001", "[TRAIN-LEFT-OFF]")[0]
    assert w.store.doc(YARD)["current_train_id"] is None
    w.board(2, {"b": "1"})
    w.time += dt.MAX_WAIT_SECONDS
    assert ok(depart(w))["train_id"].endswith("-2")


def test_a_lane_github_refuses_and_a_lane_whose_cci_went_stale_are_left_off():
    w = world(4)
    bad = w.tasks["YRD-TSK-002"]["commit_sha"]
    real = w.github.merge
    w.github.fail[("POST", "/merges$")] = lambda b: (403, {"message": "Resource not accessible by integration"}) if b["head"] == bad else (lambda s, h: (s, {"sha": h, "parents": []}))(*real(b["base"], b["head"]))
    w.ccis[w.tasks["YRD-TSK-003"]["commit_complete_id"]]["status"] = "superseded"
    out = ok(depart(w))
    assert results(out) == {"001": "merged", "002": "refused", "003": "cci_invalid", "004": "merged"}
    assert "403" in w.lines("YRD-TSK-002", "[TRAIN-LEFT-OFF]")[0] and "CCI_INVALID" in w.lines("YRD-TSK-003", "[TRAIN-LEFT-OFF]")[0]


def test_a_commit_that_reached_the_base_another_way_is_left_off():
    w = world(3)
    w.github.merge("main", w.tasks["YRD-TSK-002"]["commit_sha"])
    out = ok(depart(w))
    assert results(out)["002"] == "refused" and "COMMIT_ALREADY_ON_BASE" in w.lines("YRD-TSK-002", "[TRAIN-LEFT-OFF]")[0]


def test_a_branch_name_from_another_plane_is_passed_over():
    w = world()
    w.github.refs["train/main-1"] = w.github.refs["main"]
    assert ok(depart(w))["train_id"] == "TRN-trainyard-main-2"


def test_a_builder_who_leaves_at_the_moment_of_departure_is_not_taken():
    w = world(4)

    def leaves():
        item = w.store.doc(dt.task_key("YRD-TSK-002"))
        item.clear()
        item.update(state="none", task_id="YRD-TSK-002")

    real = w.store.put

    def put(pk, doc, expected, **kw):
        out = real(pk, doc, expected, **kw)
        if pk == YARD and doc["current_train_id"] and w.store.put is put:
            w.store.put = real
            leaves()
        return out

    w.store.put = put
    assert results(ok(depart(w))) == {"001": "merged", "002": "left", "003": "merged", "004": "merged"}
    assert w.tasks["YRD-TSK-002"]["status"] == "committed"


# ---------------------------------------------------------------------------------------------- which lanes


def names(out):
    return [lane["task_id"][-3:] for lane in out["lanes"]]


def why(out, n):
    return next(x["reason"] for x in out["left_behind"] if x["task_id"].endswith(n))


def test_a_dry_run_gives_the_same_answer_and_writes_nothing():
    w = world(6)
    w.board(7, {"src/t1.py": "2"})
    before, calls, lines = copy.deepcopy(w.store.items), len(w.github.calls), len(w.logs) + len(w.plan_logs)
    dry = ok(depart(w, dry_run=True))
    assert w.store.items == before and lines == len(w.logs) + len(w.plan_logs) and all(c[0] == "GET" for c in w.github.calls[calls:])
    assert dry["would_depart"] and names(dry) == ["001", "002", "003", "004", "005"] and why(dry, "006") == "the train is full"
    real = ok(depart(w))
    assert names(real) == names(dry) and real["left_behind"] == dry["left_behind"] and real["why"] == dry["why"]


def test_two_lanes_wait_until_the_oldest_has_waited_twenty_minutes():
    w = world(2)
    out = refused(depart(w), "TRAIN_NOT_READY")
    assert names(out) == ["001", "002"] and w.store.doc(YARD)["current_train_id"] is None
    assert ok(depart(w, dry_run=True))["would_refuse"]["code"] == "TRAIN_NOT_READY"
    w.time += dt.MAX_WAIT_SECONDS
    assert ok(depart(w))["state"] == "open"
    assert "nobody" in refused(world(0).by(LEAD, "train_depart"), "TRAIN_NOT_READY")["why"]


def test_an_urgent_task_leaves_alone_at_once():
    w = world(2)
    w.board(3, {"c": "1"}, urgent=True)
    out = ok(depart(w))
    assert names(out) == ["003"] and queue(w) == ["001", "002"] and "urgent" in why(out, "001")


def test_a_lane_without_a_test_run_rides_alone():
    w = world(3)
    w.board(4, {"d": "1"}, test_statement={"cannot_run": "needs a phone"})
    assert names(ok(depart(w, dry_run=True))) == ["001", "002", "003"]
    assert "rides alone" in why(ok(depart(w)), "004")
    ok(drop(w, abandon=True, reason="make room"))
    for t in ("001", "002", "003"):
        ok(w.by_builder("train_leave", f"YRD-TSK-{t}"))
    assert names(ok(depart(w))) == ["004"]


def test_lanes_of_one_file_do_not_ride_together_unless_the_conductor_says_why():
    w = world(3)
    w.board(4, {"src/t2.py": "2"})
    assert "YRD-TSK-002" in why(ok(depart(w, dry_run=True)), "004")
    pair = ["YRD-TSK-002", "YRD-TSK-004"]
    refused(depart(w, ride_together={"task_ids": pair}), "INVALID_INPUT")
    assert "004" in names(ok(depart(w, dry_run=True, ride_together={"task_ids": pair, "reason": "two functions"})))


def test_tasks_built_on_each_other_ride_in_order_or_not_at_all():
    w = World()
    w.by(LEAD, "train_seat")
    first = w.finish(1, {"a": "1"})
    second = w.finish(2, {"b": "1"}, parent=w.tasks[first]["commit_sha"])
    w.time += 5
    ok(w.by_builder("train_board", second))  # the later one boards first
    w.time += 5
    ok(w.by_builder("train_board", first))
    for n in (3, 4, 5, 6):
        w.board(n, {f"f{n}": "1"})
    out = ok(depart(w))
    assert names(out)[:2] == ["001", "002"] and set(results(out).values()) == {"merged"}
    ok(drop(w, task_ids=[first], reason="broken"))
    assert "YRD-TSK-002" not in w.github.pulls[current(w)["pr_number"]]["body"]  # built on what was dropped
    assert w.tasks[second]["status"] == "committed" and "built on YRD-TSK-001" in w.lines(second, "[TRAIN-DROPPED]")[0]


def test_when_a_lane_conflicts_the_lane_built_on_it_stays_too():
    w = World()
    w.by(LEAD, "train_seat")
    w.board(1, {"x": "1"})
    w.time += 1
    a = w.board(2, {"y": "1"})
    w.board(3, {"z": "1"}, parent=w.tasks[a]["commit_sha"])
    w.github.push("main", {"y": "base"})
    out = ok(depart(w))
    assert results(out) == {"001": "merged", "002": "conflict", "003": "conflict"} and "built on YRD-TSK-002" in out["lanes"][2]["reason"]


def lane(n, **kw):
    return {"task_id": f"T{n}", "commit_sha": f"c{n}", "commits": [f"c{n}"], "paths": [f"p{n}"], "deploy_target": "gamma", "urgent": False, "rides_alone": False,
            "suspect": False, "boarded_at": f"2026-12-31T08:00:0{n}Z", **kw}


def picked(*lanes):
    out = dt.select(list(lanes), dt._dw._epoch("2026-12-31T08:01:00Z"), {})
    assert len(out["chosen"]) + len(out["left_behind"]) == len(lanes)  # everybody rides or is told why not
    return [x["task_id"] for x in out["chosen"]], out


def test_selection_never_gets_stuck():
    chain = [lane(n, commits=[f"c{i}" for i in range(1, n + 1)]) for n in range(1, 8)]
    assert picked(*chain)[0] == ["T1"]  # seven in one chain do not fit, so its oldest end goes first
    assert picked(lane(1), lane(2, deploy_target="other"), lane(3), lane(4))[0] == ["T1", "T3", "T4"]
    # a suspect that is built on an ordinary lane cannot lead; the ordinary one goes first
    assert picked(lane(1, suspect="g", commits=["c1", "c2"]), lane(2))[0] == ["T2"]
    # one commit under two tasks
    assert picked(lane(1, commit_sha="s", commits=["s"]), lane(2, commit_sha="s", commits=["s"]), lane(3))[0] == ["T1", "T2", "T3"]
    halves, out = picked(lane(1, suspect="g"), lane(2, suspect="g"), lane(3, suspect="g"), lane(4))
    assert halves == ["T1", "T2"] and out["ready"]


# ---------------------------------------------------------------------------------------------- interruption and races


class Dead(BaseException):
    """The function was killed: nothing after this moment runs, not even its clean-up."""


def killed_after(w, n):
    """Let ``n`` changes to GitHub, the table or a task happen, then the process is gone."""
    left = [n]
    real_put, real_call, real_move, real_note = w.store.put, w.deps.desk.gh, w.deps.move, w.deps.note

    def counted(fn, changes=lambda *a: True):
        def call(*a, **kw):
            if left[0] <= 0:
                raise Dead()
            out = fn(*a, **kw)
            if changes(*a):
                left[0] -= 1
                if left[0] <= 0:
                    raise Dead()
            return out
        return call

    w.store.put = counted(real_put)
    w.deps.desk.gh = counted(real_call, lambda m, *a: m != "GET")
    w.deps.move, w.deps.note = counted(real_move), counted(real_note)

    def revive():
        w.store.put, w.deps.desk.gh, w.deps.move, w.deps.note = real_put, real_call, real_move, real_note
        w.time += dt.WORKING_SECONDS + 1
    return revive


def test_a_departure_killed_after_any_change_is_finished_by_the_same_call():  # AC-8
    n = 0
    while True:
        n += 1
        w = world()
        revive = killed_after(w, n)
        try:
            depart(w)
            break
        except Dead:
            pass
        revive()
        first = depart(w)
        if first[1].get("code") == "TRAIN_IN_FLIGHT":  # only its last write was missing: the train is open and whole
            assert current(w)["state"] == "open" and not current(w)["step"], n
        else:
            ok(first)
        train = current(w)
        assert train["state"] == "open" and len(w.github.pulls) == 1, n
        assert [r for r in w.github.refs if r.startswith("train/")] == [train["branch"]], n
        head = w.github.refs[train["branch"]]
        merges = [c for c in w.github.ancestors(head) if len(w.github.commits[c]["parents"]) == 2]
        assert len(merges) == 3 and head == train["head_sha"], n
        assert all(t["status"] == "pr" for t in w.tasks.values()) and sorted(w.moves) == sorted((t, "pr") for t in w.tasks), n
        assert not queue(w)
    assert n > 20


def test_a_drop_killed_after_any_change_is_finished_by_the_same_call():
    n = 0
    while True:
        n += 1
        w = world()
        ok(depart(w))
        red(w)
        revive = killed_after(w, n)
        call = dict(task_ids=["YRD-TSK-002"], reason="its test fails")
        try:
            drop(w, **call)
            break
        except Dead:
            pass
        revive()
        again = drop(w, **call)
        if again[0] != 200:  # the lane is off already and only the last write was missing
            assert again[1]["code"] in ("LANE_NOT_FOUND", "TRAIN_IN_FLIGHT"), (n, again)
        train = current(w)
        if train["step"]:
            ok(depart(w))
            train = current(w)
        assert train["state"] == "open" and train["rebuild_count"] == 1 and [x["task_id"][-3:] for x in train["lanes"]] == ["001", "003"], n
        assert w.store.doc(dt.train_key("TRN-trainyard-main-1"))["state"] == "abandoned", n
        assert [p["state"] for p in w.github.pulls.values()] == ["closed", "open"], n
        assert {t[-3:]: v["status"] for t, v in w.tasks.items()} == {"001": "pr", "002": "committed", "003": "pr"}, n
        assert w.store.doc(dt.task_key("YRD-TSK-002"))["state"] == "none", n
        assert dt.commit_refusal(w.deps, "YRD-TSK-002") is None and dt.commit_refusal(w.deps, "YRD-TSK-001"), n
    assert n > 30


def test_a_call_that_runs_out_of_time_says_what_is_next_and_the_same_call_goes_on():
    w = world()
    tick = [0.0]
    w.deps.clock = lambda: tick[0]
    real = w.deps.desk.gh

    def slow(method, path, perms, body):
        if path.endswith("/merges"):
            tick[0] += 12
        return real(method, path, perms, body)

    w.deps.desk.gh = slow
    out = ok(depart(w))
    assert out["in_progress"] and out["train_id"] and "merge the next lane" in out["next_step"] and not w.github.pulls
    assert ok(depart(w))["state"] == "open" and len(w.github.pulls) == 1


def test_two_sessions_depart_together_and_one_gets_the_train():  # AC-9
    w = world()
    refused(w.by(OTHER, "train_depart"), "NOT_CONDUCTOR")
    inner = []
    real = w.deps.desk.gh

    def meanwhile(method, path, perms, body):
        if path.endswith("/merges") and not inner:
            inner.append(None)
            inner[0] = depart(w)
        return real(method, path, perms, body)

    w.deps.desk.gh = meanwhile
    assert ok(depart(w))["state"] == "open"
    assert refused(inner[0], "TRAIN_IN_FLIGHT")["train_id"] == "TRN-trainyard-main-1" and len(w.github.pulls) == 1
    out = refused(depart(w), "TRAIN_IN_FLIGHT")
    assert out["pr_number"] == 100 and refused(depart(w, dry_run=True), "TRAIN_IN_FLIGHT")


def test_a_race_for_the_track_is_lost_cleanly():
    w = world()
    w.store.puts.clear()
    real = w.store.put

    def put(pk, doc, expected, **kw):
        if pk.startswith("TRAIN#") and w.store.put is put:
            w.store.put = real
            assert ok(depart(w))["state"] == "open"
        return real(pk, doc, expected, **kw)

    w.store.put = put
    refused(depart(w), "TRAIN_IN_FLIGHT")
    assert len(w.github.pulls) == 1 and current(w)["state"] == "open"


def test_a_branch_somebody_pushed_to_is_refused_and_the_train_can_be_ended():
    w = world()
    w.github.fail[("POST", "/pulls$")] = (500, {})
    assert depart(w)[0] == 502
    del w.github.fail[("POST", "/pulls$")]
    w.github.push("train/main-1", {"evil": "1"})
    refused(depart(w), "TRAIN_BRANCH_CHANGED")
    out = ok(drop(w, abandon=True, reason="the branch was touched"))
    assert out["state"] == "abandoned" and queue(w) == ["001", "002", "003"] and not w.github.pulls
    assert ok(depart(w))["train_id"].endswith("-2")


def test_a_new_conductor_finishes_a_train_from_its_record():  # AC-22
    w = world()
    w.github.fail[("POST", "/pulls$")] = (500, {})
    depart(w)
    del w.github.fail[("POST", "/pulls$")]
    w.ended[LEAD] = "retired"
    w.plans[(PROJECT, "YRD-PLN-002")] = {"active_agent_session": True, "active_agent_session_id": OTHER}
    seat = ok(w.by(OTHER, "train_seat", plan="YRD-PLN-002"))
    assert "in flight" in seat["next_step"] and "open the train's pull request" in w.status()["train_is"]
    out = ok(w.by(OTHER, "train_depart", plan="YRD-PLN-002"))
    assert out["state"] == "open" and current(w)["conductor_session"] == OTHER


def test_a_task_the_tracker_refuses_to_move_does_not_stop_the_others_and_is_retried_alone():
    w = world()
    w.refuse_moves = {"YRD-TSK-002"}
    out = ok(depart(w))
    assert out["tasks_not_moved"] == ["YRD-TSK-002"] and out["state"] == "open" and len(w.moves) == 2
    w.refuse_moves = set()
    assert "tasks_not_moved" not in ok(depart(w)) and w.moves[2:] == [("YRD-TSK-002", "pr")]


def test_with_the_mark_off_a_train_in_flight_can_be_ended_but_none_departs():
    w = world(4)
    ok(depart(w))
    w.entry["trains"] = False
    refused(depart(w), "TRAINS_NOT_ENABLED")
    assert ok(drop(w, abandon=True, reason="switched off"))["state"] == "abandoned"
    refused(drop(w, abandon=True, reason="again"), "TRAINS_NOT_ENABLED")


# ---------------------------------------------------------------------------------------------- red trains


def test_a_failure_that_names_a_lane_drops_it_and_the_train_is_built_again():  # AC-3
    w = world()
    ok(depart(w))
    old = current(w)
    red(w)
    seen = ok(drop(w, failing_path="src/t2.py"))
    assert seen["red"] and seen["proposed_lane"] == "YRD-TSK-002" and seen["failed_jobs"][0]["step"] == "Run tests" and current(w) == {**old, "conductor_session": LEAD}
    assert ok(drop(w, failing_path="src/none.py", dry_run=True))["proposed_lane"] is None
    out = ok(drop(w, task_ids=["YRD-TSK-002"], reason="its own test fails"))
    assert out["state"] == "open" and out["pr_number"] == 101 and out["previous_train_id"] == old["train_id"] and out["rebuild_count"] == 1
    assert results(out) == {"001": "merged", "003": "merged"} and out["dropped_from"] == old["train_id"]
    assert w.github.pulls[100]["state"] == "closed" and old["branch"] in w.github.refs and w.github.pulls[100]["body"].count("Commit-complete") == 3
    task = w.tasks["YRD-TSK-002"]
    line = w.lines("YRD-TSK-002", "[TRAIN-DROPPED]")[0]
    assert task["status"] == "committed" and w.ccis[task["commit_complete_id"]]["status"] == "active"
    for said in ("#100", "job unit", "step Run tests", "https://github.example/job/10", "commit again", old["train_id"]):
        assert said in line
    assert dt.commit_refusal(w.deps, "YRD-TSK-002") is None and not queue(w)
    w.github.set_runs(out["head_sha"])
    assert not ok(drop(w))["red"]


def bisect_until_found(w, bad):
    """Bisect until one lane is known to be bad; the check runs it took after the first red one."""
    runs = 0
    while True:
        train = current(w)
        aboard = [x["task_id"][-3:] for x in dt.in_train(train)]
        if bad in aboard:
            red(w)
            if len(aboard) == 1:
                ok(drop(w, task_ids=[f"YRD-TSK-{bad}"], reason="found by halving"))
                return runs
            ok(drop(w, bisect=True))
        else:  # green: this is the train; it merges and the other half rides next
            waiting = [t for t in queue(w) if w.store.doc(dt.task_key(f"YRD-TSK-{t}"))["suspect"]]
            doc = w.store.doc(dt.train_key(train["train_id"]))
            doc["state"] = "merged"
            w.github.merge("main", train["head_sha"])
            dt._free_track(w.deps, YARD, doc, w.github.refs["main"])
            if waiting == [bad]:
                return runs
            ok(depart(w))
        runs += 1


@pytest.mark.parametrize("bad", ["001", "002", "003", "004", "005"])
def test_bisection_finds_the_bad_lane_of_five_in_three_more_runs(bad):  # AC-4
    w = world(5)
    ok(depart(w))
    assert bisect_until_found(w, bad) <= 3
    suspects = [t for t in queue(w) if w.store.doc(dt.task_key(f"YRD-TSK-{t}"))["suspect"]]
    assert suspects in ([], [bad])  # nobody stays under suspicion for another lane's failure


def test_the_second_half_waits_under_suspicion_and_is_cleared_when_the_first_is_red():
    w = world(5)
    ok(depart(w))
    red(w)
    out = ok(drop(w, bisect=True))
    assert sorted(results(out)) == ["001", "002", "003"] and queue(w) == ["004", "005"]
    mark = lambda n: w.store.doc(dt.task_key(f"YRD-TSK-{n}"))["suspect"]  # noqa: E731
    assert mark("004") == mark("005") == "TRN-trainyard-main-1" and w.tasks["YRD-TSK-004"]["status"] == "committed"
    red(w)
    ok(drop(w, bisect=True))
    assert not mark("004") and not mark("005") and mark("003") == "TRN-trainyard-main-2"
    red(w)
    out = ok(drop(w, bisect=True))
    assert list(results(out)) == ["001"] and not mark("003") and mark("002")
    red(w)
    refused(drop(w, bisect=True), "SAME_TRAIN_RETRY")
    assert ok(drop(w, task_ids=["YRD-TSK-001"], reason="found"))["state"] == "abandoned"
    assert not mark("002") and sorted(queue(w)) == ["002", "003", "004", "005"]


def test_after_three_rebuilds_a_red_train_is_over_and_its_lanes_ride_singly():
    w = world(5)
    ok(depart(w))
    for n in (1, 2, 3):
        red(w)
        assert ok(drop(w, task_ids=[f"YRD-TSK-00{n}"], reason="suspected"))["rebuild_count"] == n
    red(w)
    out = ok(drop(w, task_ids=["YRD-TSK-004"], reason="suspected"))
    assert out["state"] == "abandoned" and "3 rebuilds" in out["ended_because"] and queue(w) == ["005"]
    assert w.store.doc(dt.task_key("YRD-TSK-005"))["rides_alone"] and w.tasks["YRD-TSK-004"]["status"] == "committed"


def test_the_same_train_is_never_built_twice_on_the_same_base():
    w = world()
    ok(depart(w))
    refused(drop(w, rebuild=True), "SAME_TRAIN_RETRY")
    red(w)
    refused(drop(w, rebuild=True), "SAME_TRAIN_RETRY")
    refused(drop(w, task_ids=["YRD-TSK-009"], reason="x"), "LANE_NOT_FOUND")
    refused(drop(w, task_ids=["YRD-TSK-001"]), "INVALID_INPUT")
    refused(drop(w, bisect=True, rebuild=True), "INVALID_INPUT")


def recorded_merge(w, branch="agent/other", word=True):
    """An ordinary pull request into main, merged with or without the desk's line."""
    sha = w.github.push(branch, {f"o{w.github.n}": "1"}, w.github.refs["main"])
    task_id = w.finish(90 + len(w.github.pulls) % 9, {"unused": str(w.github.n)})
    p = w.github.open_pull(branch, "main", title=f"{task_id}: x", body="by hand")
    status, merge = w.github.merge("main", sha)
    p.update(state="closed", merged=True, merged_at="2026-12-31T08:30:00Z", merge_commit_sha=merge, merged_head=sha)
    if word:
        w.tasks[task_id]["history"] = [{"description": f"[INFO] [IO-WORD-MERGE] session X asked to merge {REPO}#{p['number']} on io's word (io_word true)"}]
    return p


def test_a_base_that_moved_makes_a_rebuild_and_does_not_count_as_a_red_one():  # AC-12, the rebuild half
    w = world()
    ok(depart(w))
    recorded_merge(w)
    out = ok(drop(w, rebuild=True))
    assert out["state"] == "open" and out["rebuild_count"] == 0 and out["base_sha"] == w.github.refs["main"] and len(results(out)) == 3
    assert all(t["status"] == "pr" for k, t in w.tasks.items() if k[-3] == "0" and k < "YRD-TSK-004")


def test_a_failure_from_outside_drops_nobody_and_allows_one_re_run():
    w = world()
    ok(depart(w))
    refused(drop(w, outside_cause="runner outage"), "TRAIN_NOT_RED")
    run_id = red(w)
    w.github.fail[("POST", r"/actions/runs/\d+/rerun-failed-jobs")] = (201, {})
    out = ok(drop(w, outside_cause="runner outage"))
    assert out["rerun_requested"] == [run_id] and len(results(out)) == 3 and current(w)["outside_cause"] == "runner outage"
    assert [c[2] for c in w.github.calls if "rerun" in c[1]] == [{"actions": "write"}] and w.lines("YRD-TSK-001", "[TRAIN-RERUN]")
    refused(drop(w, outside_cause="again"), "SAME_TRAIN_RETRY")


def test_the_conductor_takes_a_waiting_lane_out_only_with_a_reason_on_the_task():
    w = world(2)
    w.log_status = {"YRD-TSK-001": 500}
    refused(drop(w, task_ids=["YRD-TSK-001"], reason="io wants it later"), "AUDIT_WRITE_FAILED")
    assert queue(w) == ["001", "002"]
    w.log_status = 201
    ok(drop(w, task_ids=["YRD-TSK-001"], reason="io wants it later"))
    assert queue(w) == ["002"] and "io wants it later" in w.lines("YRD-TSK-001", "[TRAIN-UNQUEUED]")[0]
    refused(drop(w, abandon=True, reason="x"), "NO_TRAIN")


# ---------------------------------------------------------------------------------------------- merges outside the desk (A-7)


def after_one_train():
    """The base is watched from the first train on."""
    w = world()
    ok(depart(w))
    ok(drop(w, abandon=True, reason="only to start the watch"))
    return w


def test_a_merge_without_a_recorded_word_stops_the_next_departure():
    w = after_one_train()
    recorded_merge(w)
    p = recorded_merge(w, "agent/sneaky", word=False)
    out = refused(depart(w), "UNRECORDED_MERGE_ON_BASE")
    assert out["pr_number"] == p["number"] and f"#{p['number']}" in out["message"] and len(out["merges"]) == 1 and out["owner"] == "io"
    assert ok(depart(w, dry_run=True))["would_refuse"]["code"] == "UNRECORDED_MERGE_ON_BASE" and w.store.doc(YARD)["current_train_id"] is None
    refused(depart(w, accept_merges=[p["merge_commit_sha"]]), "INVALID_INPUT")
    assert ok(depart(w, accept_merges=[p["merge_commit_sha"]], io_word=True))["state"] == "open"
    assert any("[TRAIN-MERGES-ACCEPTED]" in t and p["merge_commit_sha"] in t for _, t in w.plan_logs)


def test_a_direct_push_and_a_rewritten_history_are_seen_too():
    w = after_one_train()
    pushed = w.github.push("main", {"direct": "1"})
    assert refused(depart(w), "UNRECORDED_MERGE_ON_BASE")["merges"][0] == {"commit_sha": pushed, "what": "a push without a pull request"}
    w.github.refs["main"] = w.github.commit({"README.md": "1", "new": "1"}, w.github.ancestors(pushed)[-1])
    w.store.doc(YARD)["watermark"] = pushed
    assert any("rewritten" in m["what"] for m in refused(depart(w), "UNRECORDED_MERGE_ON_BASE")["merges"])


def test_an_interrupted_look_at_the_base_goes_on_where_it_stopped():
    w = after_one_train()
    for i in range(6):
        recorded_merge(w, f"agent/m{i}")
    tick = [0.0]
    w.deps.clock = lambda: tick[0]
    real = w.deps.desk.get_task

    def slow(p, t):
        tick[0] += 6
        return real(p, t)

    w.deps.desk.get_task = slow
    out = ok(depart(w))
    assert out["in_progress"] and "merges on the base" in out["next_step"] and len(w.store.doc(YARD)["settled_merges"]) == 4
    assert ok(depart(w))["train_id"]


def test_the_record_and_the_answers_can_be_stored_as_json():
    w = world()
    json.dumps([depart(w), w.status(), current(w)])
    assert len(json.dumps(current(w))) < 20_000 and PLAN in json.dumps(current(w))


def test_a_task_that_cannot_be_taken_back_now_is_taken_back_by_the_same_call_later():
    w = world(4)
    ok(depart(w))
    args = {"task_ids": ["YRD-TSK-002"], "reason": "not now"}
    w.refuse_moves = {"YRD-TSK-002"}
    assert drop(w, **args)[0] == 503 and w.tasks["YRD-TSK-002"]["status"] == "pr"
    assert not w.lines("YRD-TSK-002", "[TRAIN-DROPPED]")
    assert w.store.doc(dt.task_key("YRD-TSK-002"))["state"] == "riding"  # the tracker's proof that this train may move it
    w.refuse_moves = set()
    out = ok(drop(w, **args))
    assert out["state"] == "open" and w.tasks["YRD-TSK-002"]["status"] == "committed" and ("YRD-TSK-002", "committed") in w.moves
    assert "The task is at committed" in w.lines("YRD-TSK-002", "[TRAIN-DROPPED]")[0]


@pytest.mark.parametrize("args", [{"task_ids": ["YRD-TSK-002"], "reason": "not now"}, {"abandon": True, "reason": "not now"}])
def test_the_line_of_a_task_that_stays_at_pr_says_so_and_names_the_way_back(args):
    w = world(4)
    ok(depart(w))
    w.refuse_moves = {"YRD-TSK-002"}
    assert [drop(w, **args)[0] for _ in range(dt.MOVE_BACK_TRIES)] == [503, 503, 200]
    (line,) = w.lines("YRD-TSK-002", "[TRAIN-DROPPED]")
    assert "The task is still at pr" in line and "checkout.advance" in line and "revert_reason" in line
    assert "at committed" not in line and "in the queue" not in line and "nothing to do" not in line
    old = w.store.doc(dt.train_key("TRN-trainyard-main-1"))
    assert next(x for x in old["lanes"] if x["task_id"] == "YRD-TSK-002")["task_status"] == "pr" == w.tasks["YRD-TSK-002"]["status"]
    assert "002" not in queue(w) and dt.commit_refusal(w.deps, "YRD-TSK-002") is None  # its builder can move it


def test_a_rebuild_that_stopped_while_it_took_its_lanes_can_be_ended():
    """Every item it had not taken still names the train before, and the tracker moves a task only for the train its item names."""
    n, seen = 0, 0
    while True:
        n += 1
        w = world(4)
        ok(depart(w))
        red(w)
        revive = killed_after(w, n)
        try:
            drop(w, task_ids=["YRD-TSK-002"], reason="its test fails")
            break
        except Dead:
            pass
        revive()
        train = current(w)
        named = {w.store.doc(dt.task_key(t)).get("train_id") for t in ("YRD-TSK-001", "YRD-TSK-003", "YRD-TSK-004")}
        if train["previous_train_id"] and train["step"] == "take_lanes" and train["previous_train_id"] in named:
            seen += 1
        elif not train["previous_train_id"]:
            continue  # the drop itself was cut off; the same call finishes it
        ok(drop(w, abandon=True, reason="enough"))
        assert {t["status"] for t in w.tasks.values()} == {"committed"}, n
        waiting = {t for t in w.tasks if w.store.doc(dt.task_key(t))["state"] == "queued"}
        assert waiting == {"YRD-TSK-001", "YRD-TSK-003", "YRD-TSK-004"} and w.store.doc(YARD)["current_train_id"] is None, n
        assert all("still at pr" not in x for t in w.tasks for x in w.lines(t, "[TRAIN-DROPPED]")), n
    assert seen >= 3
