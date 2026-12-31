"""ENC-TSK-V50 (BRD DOC-90586B972525 3.3, rulings A-4 and A-7): the train merge, and single-task verbs on a train."""
import pytest

import desk_writes as dw
from test_desk_train_t66_v47 import refused
from test_desk_train_t66_v48 import YARD, Dead, current, depart, drop, killed_after, ok, queue, recorded_merge, world
from test_desk_train_world import LEAD, OTHER, PLAN, PROJECT, SCI, World, dt


def ready(n=3, **kw):
    """A train that left, with green checks."""
    w = world(n, **kw)
    ok(depart(w))
    w.github.set_runs(current(w)["head_sha"])
    return w


def merge(w, session=LEAD, plan=PLAN, **kw):
    args = {"pr_number": 100, "io_word": True, "head_sha": w.github.refs["train/main-1"], **kw}
    return w.by(session, "train_merge", plan=plan, **{k: v for k, v in args.items() if v is not None})


def nothing_happened(w):
    assert not w.github.pulls[100]["merged"] and not any(m == "PUT" for m, *_ in w.github.calls)
    assert all(t["status"] == "pr" for k, t in w.tasks.items() if k <= "YRD-TSK-003") and current(w)["state"] == "open" and not current(w)["step"]


def test_one_merge_takes_three_tasks_to_merged_main():  # AC-1 as amended
    w = ready()
    head = w.github.refs["train/main-1"]
    out = ok(merge(w))
    assert out["merged"] and out["state"] == "merged" and out["merge_sha"] == w.github.refs["main"] and out["merged_at"] and "deploy" in out["next_step"]
    assert [c[1] for c in w.github.calls if c[0] == "PUT"] == [f"/repos/{w.repo}/pulls/100/merge"]
    put = next(c for c in w.github.calls if c[0] == "PUT")
    assert put[3] == {"merge_method": "merge", "sha": head} and "train/main-1" in w.github.refs
    assert not any("workflows" in c[2] for c in w.github.calls)
    for task_id, t in w.tasks.items():
        assert t["status"] == "merged-main" and t["commit_sha"] in w.github.ancestors(w.github.refs["main"])
        texts = [x for i, x in w.logs if i == task_id]
        tags = [x.split("] [")[1].split("]")[0] for x in texts]
        assert tags[-3:] == ["TRAIN-DEPARTED", "TRAIN-IO-WORD", "TRAIN-MERGED"]
        assert head in texts[-2] and "not verified by the desk" in texts[-2] and "record the deploy" in texts[-1]
        assert w.store.doc(dt.task_key(task_id))["state"] == "none"
    assert {t for _, t in w.moves} == {"pr", "merged-main"}
    yard = w.store.doc(YARD)
    assert yard["current_train_id"] is None and yard["last_train_id"] == "TRN-trainyard-main-1"
    again = ok(merge(w))  # nothing left to do, and nothing is done twice
    assert again["merged"] and len(w.moves) == 6 and len([c for c in w.github.calls if c[0] == "PUT"]) == 1


def test_the_next_train_leaves_after_a_merge_and_sees_nothing_unrecorded():
    w = ready()
    ok(merge(w))
    for n in (4, 5, 6):
        w.board(n, {f"n{n}": "1"}, parent=w.github.refs["main"])
    assert ok(depart(w))["train_id"].endswith("-2")


def test_a_merge_that_slips_in_beside_the_trains_is_seen_by_the_next_departure():
    w = ready()
    real = w.deps.desk.gh

    def slips(method, path, perms, body):
        if method == "PUT":
            recorded_merge(w, "agent/sneaky", word=False)
        return real(method, path, perms, body)

    w.deps.desk.gh = slips
    ok(merge(w))
    w.deps.desk.gh = real
    for n in (4, 5, 6):
        w.board(n, {f"n{n}": "1"}, parent=w.github.refs["main"])
    assert len(refused(depart(w), "UNRECORDED_MERGE_ON_BASE")["merges"]) == 1


def test_without_ios_word_or_with_an_old_one_nothing_merges():  # AC-10
    w = ready()
    for args in ({"io_word": None, "head_sha": None}, {"io_word": None}, {"io_word": False}, {"io_word": False, "head_sha": None}):
        assert refused(merge(w, **args), "IO_WORD_REQUIRED")["owner"] == "io"
    refused(merge(w, io_word="yes"), "INVALID_INPUT")
    refused(merge(w, head_sha=None), "INVALID_INPUT")
    refused(merge(w, head_sha="b" * 40), "HEAD_MOVED")
    refused(merge(w, pr_number=7), "NO_TRAIN")
    refused(merge(w, session=OTHER), "NOT_CONDUCTOR")
    nothing_happened(w)
    old = current(w)["head_sha"]
    ok(drop(w, task_ids=["YRD-TSK-003"], reason="not now"))
    refused(merge(w, head_sha=old), "NO_TRAIN")  # the pull request of the word is closed
    refused(merge(w, pr_number=101, head_sha=old), "HEAD_MOVED")


def test_checks_that_are_not_green_refuse_and_the_word_stays_good():
    w = world()
    ok(depart(w))
    head = current(w)["head_sha"]
    w.github.pulls[100]["mergeable_state"] = "unstable"
    refused(merge(w), "CHECKS_NOT_GREEN")
    run = w.github.set_runs(head, None, status="in_progress")
    refused(merge(w), "CHECKS_NOT_GREEN")
    w.github.runs[head][0].update(status="completed", conclusion="failure")
    assert run and "stays good" in refused(merge(w), "CHECKS_NOT_GREEN")["message"]
    nothing_happened(w)
    assert not w.lines("YRD-TSK-001", "[TRAIN-IO-WORD]")
    w.github.runs[head][0].update(conclusion="success")
    assert ok(merge(w))["merged"]


def test_the_base_moved():  # AC-12
    w = ready()
    recorded_merge(w)
    refused(merge(w), "TRAIN_BASE_MOVED")
    nothing_happened(w)
    out = ok(drop(w, rebuild=True))
    w.github.set_runs(out["head_sha"])
    assert ok(merge(w, pr_number=out["pr_number"], head_sha=out["head_sha"]))["merged"]
    w = ready()
    recorded_merge(w, word=False)
    assert refused(merge(w), "UNRECORDED_MERGE_ON_BASE")["owner"] == "io"
    nothing_happened(w)


def edit(w, change):
    p = w.github.pulls[100]
    p["body"] = change(p["body"])


@pytest.mark.parametrize("change", [
    lambda b: b.replace("- YRD-TSK-002: Change number 2\n", ""),
    lambda b: b.replace("YRD-TSK-002", "YRD-TSK-009"),
    lambda b: b + "\nCommit-complete: CCI-" + "a" * 32,
    lambda b: "",
])
def test_a_body_that_names_other_tasks(change):
    w = ready()
    edit(w, change)
    refused(merge(w), "TRAIN_BODY_MISMATCH")
    nothing_happened(w)


def test_line_ends_as_a_browser_writes_them_change_nothing():
    w = ready()
    edit(w, lambda b: b.replace("\n", "\r\n"))
    assert ok(merge(w))["merged"]


def test_a_push_a_stale_cci_a_task_not_at_pr_and_a_workflow_file_each_refuse():
    w = ready()
    w.ccis[w.tasks["YRD-TSK-002"]["commit_complete_id"]]["status"] = "superseded"
    assert refused(merge(w), "CCI_INVALID")["task_id"] == "YRD-TSK-002"
    nothing_happened(w)
    w = ready()
    w.tasks["YRD-TSK-002"]["status"] = "committed"
    refused(merge(w), "TRAIN_NOT_READY")
    w = ready()
    w.github.fail[("GET", "/pulls/100/files")] = (200, [{"filename": ".github/workflows/x.yml"}])
    refused(merge(w), "WORKFLOW_LANE_NOT_ALLOWED")
    nothing_happened(w)
    w = ready()
    head = w.github.refs["train/main-1"]
    w.github.push("train/main-1", {"evil": "1"})
    refused(merge(w, head_sha=head), "TRAIN_BRANCH_CHANGED")
    nothing_happened(w)


def test_a_line_that_cannot_be_written_stops_the_merge():
    w = ready()
    w.log_status = {"YRD-TSK-003": 500}
    refused(merge(w), "AUDIT_WRITE_FAILED")
    nothing_happened(w)
    w.log_status = 201
    assert ok(merge(w))["merged"] and all(len(w.lines(t, "[TRAIN-IO-WORD]")) == 1 for t in w.tasks)


def test_one_refused_task_stops_no_other_and_only_it_is_tried_again():  # AC-14
    w = ready()
    w.refuse_moves = {"YRD-TSK-002"}
    out = ok(merge(w))
    assert out["merged"] and out["tasks_not_moved"] == [{"task_id": "YRD-TSK-002", "why": "NOPE: refused"}] and "only those" in out["next_step"]
    assert [w.tasks[f"YRD-TSK-00{n}"]["status"] for n in (1, 2, 3)] == ["merged-main", "pr", "merged-main"]
    assert w.store.doc(YARD)["current_train_id"] is None  # the track does not wait for it
    before = len(w.moves)
    w.refuse_moves = set()
    out = ok(merge(w))
    assert "tasks_not_moved" not in out and w.moves[before:] == [("YRD-TSK-002", "merged-main")] and len([c for c in w.github.calls if c[0] == "PUT"]) == 1
    w = ready()
    w.refuse_moves = {"YRD-TSK-002"}
    ok(merge(w))
    w.tasks["YRD-TSK-002"]["status"] = "deploy-success"  # its builder did it
    assert "tasks_not_moved" not in ok(merge(w))


def test_a_task_whose_session_ended_still_reaches_merged_main():  # AC-18
    w = ready()
    w.tasks["YRD-TSK-001"].update(active_agent_session=False, active_agent_session_id="")
    w.ended["ENC-SES-B1"] = "retired"
    ok(merge(w))
    assert w.tasks["YRD-TSK-001"]["status"] == "merged-main"


def test_a_merge_killed_after_any_change_is_finished_by_the_same_call():  # AC-8 for the merge
    n = 0
    while True:
        n += 1
        w = ready()
        head = w.github.refs["train/main-1"]
        revive = killed_after(w, n)
        try:
            merge(w)
            break
        except Dead:
            pass
        revive()
        assert ok(merge(w, head_sha=head))["merged"], n
        assert len([c for c in w.github.calls if c[0] == "PUT"]) == 1, n
        assert sorted(w.moves) == sorted((t, s) for t in w.tasks for s in ("merged-main", "pr")), n
        assert all(1 <= len(w.lines(t, "[TRAIN-IO-WORD]")) <= 2 for t in w.tasks) and w.store.doc(YARD)["current_train_id"] is None, n
    assert n > 12


def test_a_refusal_by_github_leaves_the_train_open_and_an_unclear_answer_is_read_again():
    w = ready()
    put = ("PUT", "/pulls/100/merge")
    for answer, code in (((405, {"message": "not mergeable"}), "NOT_MERGEABLE"), ((409, {"message": "Head branch was modified"}), "TRAIN_BRANCH_CHANGED")):
        w.github.fail[put] = answer
        refused(merge(w), code)
        assert current(w)["state"] == "open"
    w.github.fail[put] = (502, {})
    assert merge(w)[0] == 502 and current(w)["state"] == "merging"
    del w.github.fail[put]
    assert ok(merge(w))["merged"]


def test_a_train_somebody_merged_in_the_browser_is_taken_over_on_ios_word():
    w = ready()
    w.github.call("PUT", f"/repos/{w.repo}/pulls/100/merge", {}, {"sha": current(w)["head_sha"]})
    refused(depart(w), "TRAIN_IN_FLIGHT")
    assert ok(merge(w))["merged"] and "merged already" in w.lines("YRD-TSK-001", "[TRAIN-IO-WORD]")[0]
    assert all(t["status"] == "merged-main" for t in w.tasks.values())


def test_slow_checks_of_a_task_are_carried_over_to_the_next_call():
    w = ready()
    tick, real = [0.0], w.deps.move
    w.deps.clock = lambda: tick[0]

    def slow(*a):
        tick[0] += 13
        return real(*a)

    w.deps.move = slow
    out = ok(merge(w))
    assert out["in_progress"] and "merged-main" in out["next_step"] and len(w.moves) == 4
    ok(depart(w))  # any call on the train goes on with it; the merge is done
    ok(merge(w))
    assert all(t["status"] == "merged-main" for t in w.tasks.values())


# ---------------------------------------------------------------------------------------------- single-task verbs


@pytest.mark.parametrize("verb", ["pr_merge", "pr_update", "pr_update_branch", "pr_close", "pr_reopen", "pr_ready", "pr_label"])
def test_a_single_task_verb_on_a_train_is_refused_with_and_without_ios_word(verb):  # AC-11
    w = ready()
    task = w.tasks["YRD-TSK-001"]
    w.lease_body = {"allowed": True, "lease": {"merge_when_green": True}}
    head = current(w)["head_sha"]
    seen = set()
    for extra in ({}, {"io_word": True, "head_sha": head}, {"io_word": True, "head_sha": head, "title": "x", "labels": ["target:gamma"], "reason": "x"}, {"title": "x"}, {"label": "target:gamma"}, {"io_word": True, "head_sha": head, "label": dw.ALLOWED_LABELS[0]}):
        status, out = dw.run(verb, w.deps.desk, PROJECT, "YRD-TSK-001", {"provider": task["active_agent_session_id"], "sci": SCI, "pr_number": 100, **extra})
        assert status >= 400, out
        seen.add(out["code"])
    assert "TRAIN_PR_USE_TRAIN_VERB" in seen, seen
    nothing_happened(w)
    assert w.github.pulls[100]["state"] == "open"


def test_an_ordinary_pull_request_is_untouched_by_the_rule():
    assert dw._is_train_branch("train/main-12") and dw._is_train_branch("train/v4/main-1")
    for name in ("agent/x", "train/x", "training/main-1", "x/train/main-1", "", None):
        assert not dw._is_train_branch(name)


def test_switched_off_a_train_in_flight_can_still_merge():
    w = ready()
    w.entry["trains"] = False
    assert ok(merge(w))["merged"] and not queue(w)
    assert World(trains=False).by(LEAD, "train_merge", pr_number=1, io_word=True, head_sha="a" * 40)[1]["code"] == "TRAINS_NOT_ENABLED"


# ---------------------------------------------------------------------------------- what the second reader found


def in_browser(w, **pull):
    w.github.pulls[100].update(pull)
    w.github.call("PUT", f"/repos/{w.repo}/pulls/100/merge", {}, {"sha": w.github.refs["train/main-1"]})


@pytest.mark.parametrize("choice", [{"rebuild": True}, {"abandon": True, "reason": "x"}, {"task_ids": ["YRD-TSK-003"], "reason": "x"}])
def test_a_drop_after_a_merge_in_the_browser_is_taken_back_and_the_train_is_finished(choice):
    w = ready()
    before = {k: v for k, v in current(w).items() if k != "working_until"}
    in_browser(w)
    assert "github.train.merge" in refused(drop(w, **choice), "TRAIN_IN_FLIGHT")["next_step"]
    assert {k: v for k, v in current(w).items() if k != "working_until"} == before
    ok(merge(w))
    assert all(t["status"] == "merged-main" for t in w.tasks.values()) and w.store.doc(YARD)["current_train_id"] is None


def other_head(w):
    w.github.push("train/main-1", {"late": "1"})
    in_browser(w)


def other_base(w):
    w.github.refs["other"] = w.github.refs["main"]
    in_browser(w, base_ref="other")


@pytest.mark.parametrize("somewhere", [other_head, other_base])
@pytest.mark.parametrize("cut_off", [False, True])
def test_something_else_merged_under_the_trains_number_moves_no_task_and_locks_nothing(somewhere, cut_off):
    w = ready()
    head = current(w)["head_sha"]
    if cut_off:
        w.github.fail[("PUT", "/pulls/100/merge")] = (502, {})
        assert merge(w)[0] == 502 and current(w)["state"] == "merging"
        w.github.fail.clear()
    somewhere(w)
    assert "abandon" in refused(merge(w, head_sha=head), "TRAIN_BRANCH_CHANGED")["next_step"]
    refused(drop(w, rebuild=True) if somewhere is other_head else drop(w, task_ids=["YRD-TSK-003"], reason="x"), "TRAIN_BRANCH_CHANGED")
    ok(drop(w, abandon=True, reason="x"))
    assert all(t["status"] == "committed" for t in w.tasks.values()) and not queue(w) and w.store.doc(YARD)["current_train_id"] is None
    assert "outside the desk" in w.lines("YRD-TSK-001", "[TRAIN-DROPPED]")[0]


@pytest.mark.parametrize("pushed", [False, True])
def test_a_merge_call_without_an_answer_leaves_every_way_out_open(pushed):
    w = ready()
    head = current(w)["head_sha"]
    w.github.fail[("PUT", "/pulls/100/merge")] = (502, {})
    assert merge(w)[0] == 502
    w.github.fail.clear()
    if pushed:
        w.github.push("train/main-1", {"evil": "1"})
        refused(merge(w, head_sha=head), "TRAIN_BRANCH_CHANGED")
    ok(drop(w, abandon=True, reason="io took the word back"))
    assert not w.github.pulls[100]["merged"] and w.github.pulls[100]["state"] == "closed" and len(queue(w)) == 3


def test_a_merge_that_did_happen_without_an_answer_cannot_be_dropped():
    w = ready()
    real = w.deps.desk.gh

    def lost(method, path, perms, body):
        out = real(method, path, perms, body)
        return (504, {}) if method == "PUT" else out

    w.deps.desk.gh = lost
    assert merge(w)[0] >= 500
    w.deps.desk.gh = real
    refused(drop(w, abandon=True, reason="x"), "TRAIN_IN_FLIGHT")
    ok(merge(w))
    lines = w.lines("YRD-TSK-001", "[TRAIN-IO-WORD]")
    assert len(lines) == 1 and "outside the desk" not in lines[0]


def test_a_base_that_moves_while_the_lines_are_written_stops_the_merge():
    w = ready()
    real, done = w.deps.note, []

    def note(*a):
        if not done:
            done.append(1)
            recorded_merge(w)
        return real(*a)

    w.deps.note = note
    refused(merge(w), "TRAIN_BASE_MOVED")
    assert not w.github.pulls[100]["merged"] and current(w)["state"] == "open"


def test_the_word_of_another_session_is_a_line_of_its_own():
    w = ready()
    w.github.fail[("PUT", "/pulls/100/merge")] = (405, {"message": "x"})
    refused(merge(w), "NOT_MERGEABLE")
    refused(merge(w), "NOT_MERGEABLE")
    w.github.fail.clear()
    w.time += dt.SEAT_IDLE_SECONDS + 5
    second = "YRD-PLN-002"
    w.plans[(PROJECT, second)] = {"active_agent_session": True, "active_agent_session_id": OTHER}
    ok(w.by(OTHER, "train_seat", plan=second))
    ok(merge(w, session=OTHER, plan=second))
    lines = w.lines("YRD-TSK-001", "[TRAIN-IO-WORD]")
    assert len(lines) == 2 and LEAD in lines[0] and OTHER in lines[1]


def test_switched_off_after_the_merge_a_task_that_stayed_behind_can_still_move():
    w = ready()
    w.refuse_moves = {"YRD-TSK-002"}
    ok(merge(w))
    w.refuse_moves, w.entry["trains"] = set(), False
    ok(merge(w))
    assert w.tasks["YRD-TSK-002"]["status"] == "merged-main"
    refused(depart(w), "TRAINS_NOT_ENABLED")
    refused(drop(w), "TRAINS_NOT_ENABLED")


def test_a_task_moved_by_a_call_that_was_cut_off_still_gets_its_line():
    w = ready()
    real, puts = w.deps.note, []

    def dies(train, lane, text):
        if "[TRAIN-MERGED]" in text and not puts:
            puts.append(1)
            raise Dead()
        return real(train, lane, text)

    w.deps.note = dies
    with pytest.raises(Dead):
        merge(w)
    w.deps.note = real
    w.time += dt.WORKING_SECONDS + 1
    ok(merge(w))
    assert all(len(w.lines(t, "[TRAIN-MERGED]")) == 1 for t in w.tasks)


def test_an_ordinary_branch_that_is_named_like_a_trains_stays_ordinary():
    w = World(trains=None)
    w.deps.desk.train_branch = lambda repo, branch: dt.owns_branch(w.deps, repo, branch)
    t = w.finish(1, {"a": "1"})
    sha, session = w.tasks[t]["commit_sha"], w.tasks[t]["active_agent_session_id"]
    w.github.refs["train/model-2"] = w.github.refs.pop("agent/yrd-tsk-001-x")
    status, out = dw.run("pr_open", w.deps.desk, PROJECT, t, {"provider": session, "sci": SCI})
    assert status in (200, 201), out
    trains = ready()
    trains.deps.desk.train_branch = lambda repo, branch: dt.owns_branch(trains.deps, repo, branch)
    assert dt.owns_branch(trains.deps, trains.repo, "train/main-1") and not dt.owns_branch(trains.deps, trains.repo, "train/main-2")
    task = trains.tasks["YRD-TSK-001"]
    assert dw.run("pr_close", trains.deps.desk, PROJECT, "YRD-TSK-001", {"provider": task["active_agent_session_id"], "sci": SCI, "pr_number": 100, "reason": "x"})[1]["code"] == "TRAIN_PR_USE_TRAIN_VERB"
