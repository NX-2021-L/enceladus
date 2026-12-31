"""ENC-TSK-V47 (BRD DOC-90586B972525 sections 3.1, 3.2.1, 3.7): boarding, leaving, the seat and status."""
import json
import os
import re

import pytest

from test_desk_train_world import CLERK, LEAD, OTHER, PLAN, PROJECT, REPO, SCI, World, code_repos, dt, dw


def refused(result, code):
    status, out = result
    assert out["success"] is False and out["code"] == code, out
    if code in dt.REFUSALS:
        assert status == dt.REFUSALS[code][0] and out["owner"] and out["next_step"] in out["message"]
    return out


# ---------------------------------------------------------------------------------------------- the switch


@pytest.mark.parametrize("trains", [None, False])
def test_with_the_mark_off_every_verb_answers_trains_not_enabled_and_writes_nothing(trains):
    w = World(trains=trains)
    t = w.finish(1, {"a.py": "1"})
    for result in (w.by_builder("train_board", t), w.by_builder("train_leave", t), w.by(LEAD, "train_seat"), dt.run_status(w.deps, {"repo": REPO})):
        refused(result, "TRAINS_NOT_ENABLED")
    assert not w.store.items and not w.logs and not w.plan_logs
    assert all(c[0] == "GET" for c in w.github.calls)


def test_enceladus_is_refused_whatever_its_mark_says():
    w = World(trains=None, repo="NX-2021-L/enceladus", default_ref="v4/main")
    w.entry["trains"] = True
    t = w.finish(1, {"a.py": "1"})
    w.deps.desk.load_registry = lambda: {"nx-2021-l/enceladus": {"project_id": PROJECT, "entry": w.entry}}
    refused(w.by_builder("train_board", t), "TRAINS_NOT_ENABLED")
    refused(w.by(LEAD, "train_seat"), "TRAINS_NOT_ENABLED")


# ---------------------------------------------------------------------------------------------- boarding


def test_boarding_records_the_lane_and_leaves_the_task_committed():
    w = World()
    t = w.board(1, {"src/a.py": "1"})
    item = w.store.doc(dt.task_key(t))
    assert item["paths"] == ["src/a.py"] and item["commit_sha"] == w.tasks[t]["commit_sha"] and item["cci"] == w.tasks[t]["commit_complete_id"]
    assert (item["base"], item["branch"], item["deploy_target"], item["components"]) == ("main", "agent/yrd-tsk-001-x", "gamma", ["comp-1"])
    assert item["test_statement"]["claim"] is True and item["test_statement"]["command"] == "pytest -q"
    assert w.tasks[t]["status"] == "committed" and not w.advances
    assert len(w.lines(t)) == 1 and "[TRAIN-BOARDED]" in w.lines(t)[0] and "unproven" in w.lines(t)[0]
    assert all(c[0] == "GET" and "write" not in c[2].values() for c in w.github.calls)  # boarding never writes to GitHub
    assert dt.yard_key(REPO, "main") not in w.store.expiring


def test_a_lane_that_touches_a_workflow_file_never_boards():  # AC-7
    w = World()
    for n, path in enumerate((".github/workflows/ci.yml", ".github/workflows/deep/x.yml"), 1):
        out = refused(w.by_builder("train_board", w.finish(n, {path: "1", "a.py": str(n)})), "WORKFLOW_LANE_NOT_ALLOWED")
        assert out["workflow_files"] == [path]
    w.github.refs["main"] = w.github.push("main", {".github/workflows/old.yml": "x"})
    refused(w.by_builder("train_board", w.finish(3, {".github/workflows/old.yml": None})), "WORKFLOW_LANE_NOT_ALLOWED")
    assert not w.store.items
    w.board(4, {".github/CODEOWNERS": "x"})


def test_boarding_needs_a_committed_task_with_a_current_cci():
    w = World()
    refused(w.by_builder("train_board", w.finish(1, {"a": "1"}, status="coding-complete")), "NOT_COMMITTED")
    refused(w.by_builder("train_board", w.finish(2, {"a": "1"}, status="pr")), "ALREADY_BOARDED")
    t = w.finish(3, {"a": "1"})
    w.ccis[w.tasks[t]["commit_complete_id"]]["status"] = "superseded"
    refused(w.by_builder("train_board", t), "CCI_INVALID")
    t = w.finish(4, {"a": "1"})
    w.ccis[w.tasks[t]["commit_complete_id"]]["task_id"] = "YRD-TSK-999"
    refused(w.by_builder("train_board", t), "CCI_INVALID")
    t = w.finish(5, {"a": "1"})
    del w.ccis[w.tasks[t]["commit_complete_id"]]
    refused(w.by_builder("train_board", t), "CCI_INVALID")


def test_only_the_checkout_holder_with_its_claim_boards():
    w = World()
    t = w.finish(1, {"a": "1"})
    refused(w.by_builder("train_board", t, provider=OTHER), "CHECKOUT_REQUIRED")
    refused(w.by_builder("train_board", t, sci="SCI-" + "0" * 32), "SCI_REQUIRED")
    refused(w.by_builder("train_board", t, provider="someone"), "CALLER_NOT_A_SESSION")


def test_the_commit_must_be_the_tip_of_exactly_one_branch_and_the_target_must_resolve():
    w = World()
    t = w.finish(1, {"a": "1"})
    w.github.refs["agent/copy"] = w.tasks[t]["commit_sha"]
    refused(w.by_builder("train_board", t), "HEAD_AMBIGUOUS")
    del w.github.refs["agent/copy"]
    w.github.push("agent/yrd-tsk-001-x", {"a": "2"})
    refused(w.by_builder("train_board", t), "NOT_COMMITTED")
    refused(w.by_builder("train_board", w.finish(2, {"a": "1"}, deploy_target="undeclared")), "BASE_UNRESOLVED")
    w = World(default_ref="work")
    w.github.refs["work"] = w.github.refs["main"]
    refused(w.by_builder("train_board", w.finish(3, {"a": "1"}, deploy_target="prod")), "PRODUCTION_IS_IOS")
    assert w.board(4, {"a": "1"}) and w.store.doc(dt.yard_key(REPO, "work"))["queue"]


def test_a_task_with_its_own_open_pull_request_does_not_board_and_a_boarded_task_opens_none():
    w = World()
    t = w.finish(1, {"a": "1"})
    w.github.open_pull("agent/yrd-tsk-001-x", "main")
    assert refused(w.by_builder("train_board", t), "ALREADY_BOARDED")["pr_number"] == 100
    t = w.board(2, {"b": "1"})
    assert "github.train.leave" in dt.boarded_refusal(w.deps, t)["message"]
    w.deps.desk.boarded = lambda task_id: dt.boarded_refusal(w.deps, task_id)
    status, out = dw.run("pr_open", w.deps.desk, PROJECT, t, {"provider": "ENC-SES-B2", "sci": SCI})
    assert (status, out["code"]) == (409, "ALREADY_BOARDED") and len(w.github.pulls) == 1
    assert w.by_builder("train_leave", t)[0] == 200
    assert dw.run("pr_open", w.deps.desk, PROJECT, t, {"provider": "ENC-SES-B2", "sci": SCI})[0] == 200


@pytest.mark.parametrize("change", [
    {"exit_code": 1}, {"exit_code": True}, {"exit_code": None}, {"commit_sha": "0" * 40}, {"commit_sha": ""}, {"ran_at": "yesterday"}, {"ran_at": "2027-01-31T07:50:00Z"},
])
def test_a_test_statement_that_proves_nothing_is_refused(change):
    w = World()
    t = w.finish(1, {"a": "1"})
    refused(w.by_builder("train_board", t, test_statement=w.statement(t, **change)), "TEST_STATEMENT_REQUIRED")
    assert not w.store.items


def test_a_missing_statement_is_refused_and_cannot_run_rides_alone():
    w = World()
    t = w.finish(1, {"a": "1"})
    refused(w.by_builder("train_board", t, test_statement=None), "TEST_STATEMENT_REQUIRED")
    refused(w.by_builder("train_board", t, test_statement={"cannot_run": "no mac", "exit_code": 0}), "TEST_STATEMENT_REQUIRED")
    refused(w.by_builder("train_board", t, test_statement={"cannot_run": ""}), "INVALID_INPUT")
    refused(w.by_builder("train_board", t, test_statement=w.statement(t, command="AWS AKIA" + "A" * 16)), "TEXT_LOOKS_LIKE_A_SECRET")
    status, out = w.by_builder("train_board", t, test_statement={"cannot_run": "needs a phone"})
    assert status == 200 and out["rides_alone"] is True and "rides alone" in w.lines(t)[0]


def test_a_commit_the_base_already_has_and_a_lane_too_large_to_record_are_refused(monkeypatch):
    w = World()
    t = w.finish(1, {"a": "1"})
    w.github.merge("main", w.tasks[t]["commit_sha"])
    refused(w.by_builder("train_board", t), "COMMIT_ALREADY_ON_BASE")
    monkeypatch.setattr(dt, "MAX_LANE_BYTES", 900)
    refused(w.by_builder("train_board", w.finish(2, {f"dir/file{i}": "1" for i in range(60)})), "LANE_TOO_LARGE")


def test_every_commit_of_a_long_lane_is_recorded():
    w = World()
    tip = None
    for i in range(260):
        tip = w.github.push("agent/long", {"a": str(i)})
    del w.github.refs["agent/long"]
    t = w.board(1, {"a": "end"}, parent=tip)
    assert len(w.store.doc(dt.task_key(t))["commits"]) == 261


def test_boarding_twice_is_refused_and_a_half_written_boarding_is_repaired():
    w = World()
    t = w.board(1, {"a": "1"})
    refused(w.by_builder("train_board", t), "ALREADY_BOARDED")
    # the call that wrote the task's item but not the yard
    yard = dt.yard_key(REPO, "main")
    w.store.items[yard][1]["queue"] = []
    assert w.by_builder("train_board", t)[0] == 200
    assert [q["task_id"] for q in w.store.doc(yard)["queue"]] == [t]
    # the call whose worklog line failed: boarded, and the same call writes the line
    w.log_status = 500
    t2 = w.finish(2, {"b": "1"})
    status, out = w.by_builder("train_board", t2)
    assert status == 200 and out["worklog_written"] is False and "same call" in out["next_step"]
    w.log_status = 201
    assert w.by_builder("train_board", t2)[1]["worklog_written"] is True
    assert len(w.lines(t2)) == 1 and len(w.store.doc(yard)["queue"]) == 2


def test_two_tasks_boarding_at_the_same_moment_are_both_in_the_queue():
    w = World()
    w.board(1, {"a": "1"})
    t2, t3 = w.finish(2, {"b": "1"}), w.finish(3, {"c": "1"})

    def when_yard_is_written(put=w.store.put):
        def racing(pk, doc, expected, **kw):
            if pk.startswith("TRAIN_YARD"):
                w.store.put = put
                assert w.by_builder("train_board", t3)[0] == 200
            return put(pk, doc, expected, **kw)
        return racing

    w.store.put = when_yard_is_written()
    assert w.by_builder("train_board", t2)[0] == 200
    assert {q["task_id"] for q in w.store.doc(dt.yard_key(REPO, "main"))["queue"]} == {"YRD-TSK-001", t2, t3}


def test_state_that_cannot_be_read_or_written_is_said_and_nothing_else_happens():
    for fail in ("get", "put"):
        w = World()
        t = w.finish(1, {"a": "1"})
        w.store.fail = fail
        out = refused(w.by_builder("train_board", t), "TRAIN_STATE_UNAVAILABLE")
        assert out["error_type"] == "TimeoutError" and not w.logs
        assert w.by(LEAD, "train_seat")[1]["code"] == "TRAIN_STATE_UNAVAILABLE"


# ---------------------------------------------------------------------------------------------- leaving


def test_a_builder_leaves_until_departure_begins_and_also_with_the_mark_off():
    w = World()
    t = w.board(1, {"a": "1"})
    w.entry["trains"] = False
    status, out = w.by_builder("train_leave", t)
    assert status == 200 and out["left"] and w.store.doc(dt.task_key(t))["state"] == "none"
    assert not w.store.doc(dt.yard_key(REPO, "main"))["queue"] and len(w.lines(t, "[TRAIN-LEFT]")) == 1
    w.entry["trains"] = True
    refused(w.by_builder("train_leave", t), "NOT_BOARDED")


def riding(w, t, state="open"):
    item = w.store.doc(dt.task_key(t))
    item.update(state="riding", train_id="trn-1")
    w.store.items[dt.train_key("trn-1")] = (1, {"train_id": "trn-1", "repo": REPO, "state": state})


def test_after_departure_a_leave_a_board_and_another_commit_are_refused_until_the_train_is_over():
    w = World()
    t = w.board(1, {"a": "1"})
    riding(w, t)
    refused(w.by_builder("train_leave", t), "TASK_ON_TRAIN")
    refused(w.by_builder("train_board", t), "ALREADY_BOARDED")
    assert dt.commit_refusal(w.deps, t)["code"] == "TASK_ON_TRAIN" and dt.boarded_refusal(w.deps, t)["code"] == "ALREADY_BOARDED"
    for over in ("merged", "abandoned"):
        riding(w, t, over)
        assert dt.commit_refusal(w.deps, t) is None and dt.boarded_refusal(w.deps, t) is None


def test_a_new_commit_takes_the_task_out_of_the_queue():
    w = World()
    t = w.board(1, {"a": "1"})
    assert dt.commit_refusal(w.deps, t) is None  # a waiting task may commit again
    assert dt.commit_replaced(w.deps, t, w.tasks[t]["commit_complete_id"]) is False
    assert dt.commit_replaced(w.deps, t, "CCI-" + "9" * 32) is True
    assert not w.status()["queue"]
    assert dt.commit_replaced(w.deps, t, "") is False


def test_a_lane_stays_when_its_builders_session_has_ended():
    w = World()
    t = w.board(1, {"a": "1"})
    w.ended["ENC-SES-B1"] = "retired"
    w.tasks[t].update(active_agent_session=False, active_agent_session_id="")
    assert [lane["task_id"] for lane in w.status()["queue"]] == [t]


# ---------------------------------------------------------------------------------------------- the seat


def test_the_seat_is_taken_by_the_plans_holder_and_by_nobody_else():
    w = World()
    refused(w.by(OTHER, "train_seat"), "PLAN_CHECKOUT_REQUIRED")
    refused(w.by(LEAD, "train_seat", plan="YRD-PLN-404"), "PLAN_CHECKOUT_REQUIRED")
    refused(w.by(LEAD, "train_seat", sci="x"), "SCI_REQUIRED")
    status, out = w.by(LEAD, "train_seat")
    assert status == 200 and out["seat"]["session_id"] == LEAD and out["seat"]["expires_at"] == "2026-12-31T09:00:00Z"


def second_plan(w, plan="YRD-PLN-002", holder=OTHER):
    w.plans[(PROJECT, plan)] = {"active_agent_session": True, "active_agent_session_id": holder}
    return plan


def test_two_plan_holders_cannot_hold_one_seat_even_when_they_ask_together():
    w = World()
    second = second_plan(w)
    answers = []
    w.store.race = lambda: answers.append(w.by(OTHER, "train_seat", plan=second))
    out = refused(w.by(LEAD, "train_seat"), "NOT_CONDUCTOR")
    assert answers[0][0] == 200 and out["seat_holder"] == OTHER
    assert w.status()["seat"]["session_id"] == OTHER


@pytest.mark.parametrize("how, why", [("idle", "an hour"), ("session", "session ended"), ("plan", "was released")])
def test_an_expired_seat_goes_to_another_plan_holder(how, why):  # AC-22, the seat half
    w = World()
    second = second_plan(w)
    assert w.by(LEAD, "train_seat")[0] == 200
    refused(w.by(OTHER, "train_seat", plan=second), "NOT_CONDUCTOR")
    if how == "idle":
        w.time += dt.SEAT_IDLE_SECONDS
    elif how == "session":
        w.ended[LEAD] = "retired"
    else:
        w.plans[(PROJECT, PLAN)].update(active_agent_session=False, active_agent_session_id="")
    assert w.status()["seat"]["live"] is False and why in w.status()["seat"]["free_because"]
    status, out = w.by(OTHER, "train_seat", plan=second)
    assert status == 200 and out["taken_from"] == LEAD and why in out["taken_because"]
    refused(w.by(LEAD, "train_seat"), "NOT_CONDUCTOR" if how != "plan" else "PLAN_CHECKOUT_REQUIRED")


def test_a_session_or_plan_that_cannot_be_read_frees_no_seat():
    w = World()
    second = second_plan(w)
    w.by(LEAD, "train_seat")

    def unreadable(_):
        raise TimeoutError("sessions")

    w.deps.session_ended = unreadable
    refused(w.by(OTHER, "train_seat", plan=second), "TRAIN_STATE_UNAVAILABLE")


def test_a_merge_clerk_is_named_on_the_plan_with_both_ids_before_the_seat_is_given():
    w = World()
    w.plan_log_status = 500
    refused(w.by(LEAD, "train_seat", merge_clerk=CLERK), "AUDIT_WRITE_FAILED")
    assert w.status()["seat"] is None
    w.plan_log_status = 201
    w.ended["ENC-SES-GONE"] = "absent"
    refused(w.by(LEAD, "train_seat", merge_clerk="ENC-SES-GONE"), "SESSION_NOT_LIVE")
    refused(w.by(LEAD, "train_seat", merge_clerk="bob"), "INVALID_INPUT")
    status, out = w.by(LEAD, "train_seat", merge_clerk=CLERK)
    assert status == 200 and out["seat"]["session_id"] == CLERK and out["seat"]["plan_holder"] == LEAD
    assert len(w.plan_logs) == 1 and LEAD in w.plan_logs[0][1] and CLERK in w.plan_logs[0][1] and w.plan_logs[0][0] == PLAN
    assert w.by(CLERK, "train_seat")[1]["seat"]["session_id"] == CLERK  # the clerk keeps it
    refused(w.by(CLERK, "train_seat", merge_clerk=OTHER), "PLAN_CHECKOUT_REQUIRED")  # and cannot pass it on
    w.time += dt.SEAT_IDLE_SECONDS
    refused(w.by(CLERK, "train_seat"), "PLAN_CHECKOUT_REQUIRED")  # nor take it again once it expired
    status, out = w.by(LEAD, "train_seat")
    assert status == 200 and out["seat"]["session_id"] == LEAD


def test_the_plans_holder_takes_the_seat_back_from_its_clerk_and_either_gives_it_up():
    w = World()
    w.by(LEAD, "train_seat", merge_clerk=CLERK)
    assert w.by(LEAD, "train_seat")[1]["taken_from"] == CLERK
    refused(w.by(CLERK, "train_seat", release=True), "NOT_CONDUCTOR")
    assert w.by(LEAD, "train_seat", release=True)[1]["seat"] is None
    w.by(LEAD, "train_seat", merge_clerk=CLERK)
    assert w.by(CLERK, "train_seat", release=True)[0] == 200


def test_a_conductors_call_keeps_the_seat_and_others_are_named_the_holder():
    w = World()
    refused(run_conductor(w, LEAD), "NOT_CONDUCTOR")
    w.by(LEAD, "train_seat")
    w.time += dt.SEAT_IDLE_SECONDS - 1
    assert run_conductor(w, LEAD)[0] == 200
    w.time += dt.SEAT_IDLE_SECONDS - 1
    assert run_conductor(w, LEAD)[0] == 200
    assert refused(run_conductor(w, OTHER), "NOT_CONDUCTOR")["seat_holder"] == LEAD
    w.entry["trains"] = False
    refused(run_conductor(w, LEAD), "TRAINS_NOT_ENABLED")
    refused(run_conductor(w, LEAD, winding_down=True), "TRAINS_NOT_ENABLED")
    w.store.doc(dt.yard_key(REPO, "main"))["current_train_id"] = "trn-1"
    assert run_conductor(w, LEAD, winding_down=True)[0] == 200  # a train in flight can still be finished
    assert w.by(LEAD, "train_seat")[0] == 200


def run_conductor(w, session, **kw):
    return dt._guard("x", w.deps, lambda: (200, {"success": bool(dt.conductor(w.deps, PROJECT, PLAN, {"provider": session, "sci": SCI, "repo": REPO}, **kw))}))


def test_a_repository_that_needs_the_lease_needs_it_for_a_train_too():
    w = World(lease_repos=frozenset({REPO.lower()}))
    w.lease_body = {"allowed": False}
    refused(w.by(LEAD, "train_seat"), "WRITE_VERB_NOT_ALLOWED")
    refused(w.by_builder("train_board", w.finish(1, {"a": "1"})), "WRITE_VERB_NOT_ALLOWED")


# ---------------------------------------------------------------------------------------------- status


def test_status_returns_the_whole_record():  # AC-22, the record half
    w = World()
    t = w.board(1, {"a": "1"})
    w.by(LEAD, "train_seat")
    train = {"train_id": "trn-1", "repo": REPO, "state": "assembling", "next_step": "merge lane 2", "lanes": [{"task_id": "YRD-TSK-009", "result": "merged"}]}
    w.store.items[dt.train_key("trn-1")] = (1, train)
    w.store.doc(dt.yard_key(REPO, "main"))["current_train_id"] = "trn-1"
    w.time += 90
    out = w.status()
    assert out["train"] == train and out["current_train_id"] == "trn-1" and out["seat"]["live"] is True
    lane = out["queue"][0]
    assert lane["task_id"] == t and lane["waited_seconds"] == 90 and lane["paths"] == ["a"] and lane["cci"] and lane["test_statement"]["claim"]
    assert out["rules"] == {"min_lanes": 3, "max_lanes": 5, "max_wait_seconds": 1200, "seat_idle_seconds": 3600}
    refused(dt.run_status(w.deps, {"repo": REPO, "train_id": "trn-9"}), "TRAIN_NOT_FOUND")
    refused(dt.run_status(w.deps, {}), "INVALID_INPUT")


def test_status_names_no_path_of_an_excluded_repository():
    w = World()
    w.entry["read_class"] = "excluded"
    w.board(1, {"secret/name.py": "1"})
    assert "secret/name.py" not in json.dumps(w.status()) and w.status()["queue"][0]["changed_paths"] == 1


# ---------------------------------------------------------------------------------------------- the table


class Table:
    def __init__(self):
        self.items, self.calls = {}, []

    def get_item(self, TableName, Key, ConsistentRead):
        assert ConsistentRead is True
        return {"Item": self.items[Key["pk"]["S"]]} if Key["pk"]["S"] in self.items else {}

    def put_item(self, TableName, Item, ConditionExpression, ExpressionAttributeNames=None, ExpressionAttributeValues=None):
        self.calls.append(TableName)
        old = self.items.get(Item["pk"]["S"])
        ok = old is None if ConditionExpression == "attribute_not_exists(pk)" else bool(old) and old["rev"] == ExpressionAttributeValues[":r"]
        if not ok:
            exc = RuntimeError("conditional")
            exc.response = {"Error": {"Code": "ConditionalCheckFailedException"}}
            raise exc
        self.items[Item["pk"]["S"]] = Item


def test_the_store_writes_on_a_revision_and_only_finished_items_expire():
    table = Table()
    store = dt.DynamoStore(table, "enceladus-checkout-tokens", 90 * 86400)
    assert store.get("TRAIN#1") == (0, None)
    store.put("TRAIN#1", {"state": "open"}, 0)
    assert store.get("TRAIN#1") == (1, {"state": "open"}) and "ttl" not in table.items["TRAIN#1"]
    for stale in (0, 2):
        with pytest.raises(dt.RevisionConflict):
            store.put("TRAIN#1", {"state": "x"}, stale)
    store.put("TRAIN#1", {"state": "merged"}, 1, expires=True)
    assert store.get("TRAIN#1")[0] == 2 and int(table.items["TRAIN#1"]["ttl"]["N"]) > 0
    assert set(table.calls) == {"enceladus-checkout-tokens"}


# ---------------------------------------------------------------------------------------------- the wiring


def load_service():
    import importlib.util
    spec = importlib.util.spec_from_file_location("checkout_lf_v47", os.path.join(os.path.dirname(os.path.abspath(__file__)), "lambda_function.py"))
    lf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lf)
    return lf


def event(method, path, body=None, query=None):
    return {"requestContext": {"http": {"method": method, "path": path}}, "body": json.dumps(body or {}), "queryStringParameters": query, "headers": {}}


def test_the_routes_reach_the_verbs():
    lf = load_service()
    w = World()
    lf._train_deps = lambda: w.deps
    lf._is_authenticated = lambda e: True
    lf._cookie_write_refusal = lambda e, m: None
    t = w.finish(1, {"a": "1"})
    base = f"/api/v1/checkout/{PROJECT}"
    body = {"provider": "ENC-SES-B1", "sci": SCI, "test_statement": w.statement(t)}

    def send(*args, **kw):
        resp = lf._lambda_handler_inner(event(*args, **kw), None)
        return resp["statusCode"], json.loads(resp["body"])

    assert send("POST", f"{base}/task/{t}/train_board", body)[0] == 200
    assert send("POST", f"{base}/plan/{PLAN}/train_seat", {"provider": LEAD, "sci": SCI, "repo": REPO})[0] == 200
    status, out = send("GET", "/api/v1/checkout/trains/status", query={"repo": REPO})
    assert status == 200 and out["queue"][0]["task_id"] == t
    assert send("POST", f"{base}/task/{t}/train_leave", body)[0] == 200
    status, out = send("POST", f"{base}/task/{t}/train_leave", body)
    assert status == 409 and out["error_envelope"]["code"] == "NOT_BOARDED" and out["error_envelope"]["details"]["next_step"]
    assert send("GET", f"{base}/task/{t}/train_board")[0] == 405 and send("POST", "/api/v1/checkout/trains/status")[0] == 405


def test_a_riding_task_takes_no_other_commit_and_a_failing_train_record_stops_no_ordinary_work():
    lf = load_service()
    w = World()
    lf._train_deps = lambda: w.deps
    t = w.board(1, {"a": "1"})
    riding(w, t)
    w.tasks[t]["components"] = ["comp-1"]
    lf._get_task = lambda p, i: (200, w.tasks[i])
    lf._validate_sci_gate = lambda *a, **k: None
    lf._scope_call = lambda *a, **k: None
    for target, evidence in (("committed", {"commit_sha": "9" * 40}), ("coding-complete", {"revert_reason": "again"})):
        resp = lf._handle_advance(PROJECT, t, {"target_status": target, "provider": "ENC-SES-B1", "sci": SCI, "transition_evidence": evidence})
        assert resp["statusCode"] == 409 and json.loads(resp["body"])["error_envelope"]["code"] == "TASK_ON_TRAIN", target
    w.store.fail = "get"
    assert lf._train_call("commit_refusal", t) is None and lf._train_call("boarded_refusal", t) is None


def test_no_refusal_text_is_missing_a_next_step():
    for code, (status, owner, step) in dt.REFUSALS.items():
        assert re.fullmatch(r"[A-Z_]+", code) and 400 <= status < 600 and owner and step.endswith("."), code
    assert code_repos.TRAINS_NEVER == frozenset({"nx-2021-l/enceladus"})
