"""ENC-TSK-U27-0C, 0D, 0E, 0F (server side), 0G, 0J and 0K: what the scope verdict does to one task.

Acceptance tests of BRD DOC-1CF837073748 section 11.1 that are proved here: AT-4, AT-5 (the answer the pull request gate
reads), AT-7, AT-8, AT-10 (at merged-main and at the close), AT-11 (evidence recomputed) and AT-12. AT-6 is in test_scope_desk_u27.py.
The world of fakes is in test_scope_gate_u27.py: the real ``lambda_handler``, a fake tracker, tables and git repository.

Run: python3 -m pytest test_scope_checkout_u27.py -q
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time

import pytest

import scope_gate as sg

import scope_store
import scope_verdict as sv
import component_ownership as co  # on sys.path once the two modules above are imported
from test_scope_gate_u27 import (  # noqa: F401  (world is a fixture)
    BRANCH, COMPANIONS, HERE, OTHER, PROJECT, REPO, SCI, SES, TASK, envelope, scope_lines, world,
)

SCI2, SES2 = "SCI-" + "b" * 32, "ENC-SES-TS2"


def statuses(w):
    return [v for f, v in w.patches if f == "status"]


def gate(w, head=None, cci=None, repo=REPO, base="v4/main"):
    """What the PR Commit Gate reads."""
    status, body = w.call("GET", f"/validate/commit-complete/{cci or w.task['commit_complete_id']}",
                          query={"repo": repo, "head": head or w.hub.refs[BRANCH], "base": base})
    assert status == 200 and body["valid"] is True
    return body["scope"]


# ---------------------------------------------------------------------------
# checkout.task: the pin (0C)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", [None, "observe", "enforce", "off"])
def test_checkout_pins_the_component_list_in_every_mode(world, mode):
    w = world(mode, components=["comp-b", "comp-a"])
    status, body = w.checkout()
    assert status == 200 and w.task["checkout_components"] == ["comp-a", "comp-b"]
    if mode == "off":
        assert "scope" not in body
    else:
        assert body["scope"] == {
            "mode": mode or "observe", "stage": "A", "repo": REPO,
            "components": [{"component_id": "comp-a", "claims": [f"{REPO}:a/**"]},
                           {"component_id": "comp-b", "claims": [f"{REPO}:b/**"]}],
        }


def test_a_second_checkout_with_the_same_list_writes_nothing(world):
    w = world("enforce")
    w.checkout()
    w.act("checkout", {"provider": SES, "active_agent_session_id": SES}, "DELETE")
    before = len(w.patches), len(w.worklog)
    w.checkout()
    fields = [f for f, _ in w.patches[before[0]:]]
    assert not set(fields) & {"checkout_components", "scope_corrections", "scope_latch"}
    assert "scope_corrections" not in w.task and not [t for t in w.worklog if "[SCOPE]" in t]


def test_a_changed_list_counts_a_correction_with_one_worklog_line_that_names_both(world):
    w = world("observe")
    w.checkout("comp-a")
    w.checkout("comp-b")
    w.checkout("comp-b", "comp-docs")
    assert w.task["checkout_components"] == ["comp-b", "comp-docs"] and w.task["scope_corrections"] == 2
    assert [t for t in w.worklog if "[SCOPE]" in t] == [
        "[SCOPE] scope correction 1: this checkout pins comp-b; the one before pinned comp-a.",
        "[SCOPE] scope correction 2: this checkout pins comp-b, comp-docs; the one before pinned comp-b.",
    ]


def test_components_without_any_claim_are_refused_in_enforce(world):
    w = world("enforce")
    status, code, env = envelope(w.checkout("comp-bare"))
    assert (status, code) == (409, "SCOPE_NO_CLAIMS")
    assert "comp-bare" in env["message"] and env["details"]["ways_to_clear"]
    assert w.task["active_agent_session"] is False and "checkout_components" not in w.task and not w.patches
    assert w.checkout("comp-bare", "comp-a")[0] == 200  # one component with a claim is enough


def test_a_claims_read_that_fails_refuses_no_checkout(world, caplog):
    w = world("enforce")
    real, seen = w.tables.get_item, []

    def get_item(**kwargs):
        if kwargs.get("ProjectionExpression") == "ownership_claims":
            seen.append(1)
            raise RuntimeError("down")
        return real(**kwargs)

    w.tables.get_item = get_item
    assert w.checkout()[0] == 200 and seen and w.task["checkout_components"] == ["comp-a"]
    assert "error=claims_unreadable" in caplog.text


CLAIMS = {
    "no claim": {"sci": None},
    "not a claim id": {"sci": "SCI-short"},
    "unknown claim": {"sci": "SCI-" + "e" * 32},
    "another session's claim": {"sci": SCI2},
    "a revoked claim": {"row": {"revoked": True}},
    "an expired claim": {"row": {"ttl": 1000}},
    "a commit id in place of a claim": {"row": {"token_type": "CCI"}},
    "no session": {"provider": "github", "sci": SCI},
}


@pytest.mark.parametrize("case", CLAIMS)
def test_a_caller_without_a_valid_claim_never_pins(world, monkeypatch, case):
    given = CLAIMS[case]
    for mode in ("observe", "enforce"):
        w = world(mode)
        w.claim(SCI2, SES2)
        if "row" in given:
            w.claim(SCI, SES, **given["row"])
        w.patch.setattr("checkout_service_u27._validate_sci_gate", lambda *a, **k: None)  # the old gate would refuse some of these first
        answer = w.checkout(provider=given.get("provider", SES), sci=given.get("sci", SCI))
        if mode == "enforce":
            assert envelope(answer)[:2] == (403, "SCOPE_CLAIM_REQUIRED")
            assert w.task["active_agent_session"] is False
        else:
            assert answer[0] == 200
        assert "checkout_components" not in w.task


def test_a_task_whose_arc_makes_no_commit_is_never_refused(world):
    w = world("enforce", transition_type="no_code", components=["comp-docs"])
    status, body = w.checkout(provider="github", sci=None)
    assert status == 200 and "scope" not in body
    w = world("enforce", transition_type="no_code", components=["comp-docs"])
    assert w.checkout()[0] == 200 and w.task["checkout_components"] == ["comp-docs"]  # the pin is kept even so


PIN_LOST = "[SCOPE] error=write_failed point=checkout.task task=PRJ-TSK-1 reason=checkout_components:400"


def test_in_observe_a_pin_the_tracker_does_not_take_is_one_log_line_and_nothing_else(world, caplog):
    w = world("observe")
    _, expected = w.checkout()
    w = world("observe")
    w.refuse_fields = {"checkout_components"}  # what the tracker answers to a write that came over HTTP: RESERVED_FIELD
    status, body = w.checkout()
    assert status == 200 and body["scope"] == expected["scope"] and "checkout_components" not in w.task
    assert [r.getMessage() for r in caplog.records if "write_failed" in r.getMessage()] == [PIN_LOST]


def test_in_enforce_a_checkout_whose_pin_is_not_stored_is_not_made(world, caplog):
    """Else the task would be held with the pin of an earlier checkout: here comp-b, whose files would then pass."""
    w = world("enforce")
    assert w.checkout("comp-a", "comp-b")[0] == 200 and w.release()[0] == 200
    w.refuse_fields = {"checkout_components"}
    patches = len(w.patches)
    status, code, env = envelope(w.checkout("comp-a"))
    assert (status, code) == (409, "SCOPE_NOT_PINNED") and PIN_LOST in caplog.text
    assert env["details"]["reason"] == "pin_not_stored" and env["details"]["ways_to_clear"] == ["Check the task out again."]
    assert "was not checked out" in env["message"]
    assert w.task["active_agent_session"] is False and len(w.patches) == patches  # nothing to undo
    w.refuse_fields = set()
    assert w.checkout()[0] == 200 and w.task["checkout_components"] == ["comp-a"] and w.task["scope_corrections"] == 1


def test_in_enforce_a_checkout_that_the_tracker_refuses_changes_no_pin(world):
    w = world("enforce").ready("comp-a")
    real = w.tracker
    w.patch.setattr("checkout_service_u27._tracker_request", lambda method, path, payload=None: (
        (409, {"error": "Task already checked out"}) if (method, path[-9:]) == ("POST", "/checkout") else real(method, path, payload)))
    assert w.checkout("comp-a", "comp-b")[0] == 409  # by the session that holds it: a pin is changed by a release and a checkout
    assert w.task["checkout_components"] == ["comp-a"] and "scope_corrections" not in w.task


def test_in_enforce_an_answer_names_what_was_not_stored(world):
    w = world("enforce")
    assert w.checkout("comp-a")[0] == 200 and w.release()[0] == 200
    w.refuse_fields = {"scope_corrections"}
    assert w.checkout("comp-a", "comp-b")[1]["scope"]["not_stored"] == ["scope_corrections", "worklog"]
    w.refuse_fields = {"scope_evidence"}
    w.advance("coding-complete")
    status, body = w.committed(w.push({"a/one.py": "a2"}))
    assert status == 200 and body["scope"]["not_stored"] == ["scope_evidence"]
    w = world("observe").ready()
    w.refuse_fields = {"scope_evidence"}
    assert "not_stored" not in w.committed(w.push({"a/one.py": "a2"}))[1]["scope"]


# ---------------------------------------------------------------------------
# committed (0D)
# ---------------------------------------------------------------------------


def test_at4_a_documentation_task_that_changes_code_is_refused_with_the_file_and_its_owner(world, caplog):
    caplog.set_level(logging.INFO)
    w = world("enforce", components=["comp-docs"]).ready()
    head = w.push({"docs/d.md": "better", "a/one.py": "changed"})
    status, code, env = envelope(w.committed(head))
    assert (status, code) == (409, "SCOPE_OUTSIDE")
    assert "a/one.py" in env["message"] and "comp-a" in env["message"]
    assert env["details"]["outside_paths"] == [{"path": "a/one.py", "owner": "comp-a"}]
    assert env["details"]["owners_needed"] == ["comp-a"] and len(env["details"]["ways_to_clear"]) == 2
    # nothing moved, no commit id was made, and the refusal is remembered
    assert statuses(w) == ["in-progress", "coding-complete"] and "commit_complete_id" not in w.task and "scope_evidence" not in w.task
    latch = w.task["scope_latch"]
    assert latch.pop("set_at") and latch == {
        "repo": REPO, "head": head, "point": "committed", "codes": ["SCOPE_OUTSIDE"], "manifest_hash": env["details"]["manifest_hash"],
    }
    assert "a/one.py" not in "".join(r.getMessage() for r in caplog.records if "[SCOPE]" in r.getMessage())


def test_at12_the_same_change_passes_when_the_mode_is_not_set_and_is_logged(world, caplog):
    caplog.set_level(logging.INFO)
    w = world(None, components=["comp-docs"]).ready()
    status, body = w.committed(w.push({"a/one.py": "changed"}))
    assert status == 200 and body["commit_complete_id"].startswith("CCI-") and w.task["status"] == "committed"
    assert body["scope"]["would_refuse"] is True and body["scope"]["codes"] == ["SCOPE_OUTSIDE"]
    assert body["scope"]["outside_paths"] == [{"path": "a/one.py", "owner": "comp-a"}] and body["scope"]["ways_to_clear"]
    assert "scope_latch" not in w.task
    stored = w.task["scope_evidence"][f"{REPO}|committed"]
    assert stored["would_refuse"] is True and stored["mode"] == "observe"
    assert "mode=observe" in scope_lines(caplog)[-1] and "would_refuse=true" in scope_lines(caplog)[-1]


def test_at8_only_pinned_components_and_a_companion_path_pass_everywhere(world):
    w = world("enforce", "B").ready("comp-a", "comp-b")
    head = w.push({"a/one.py": "a2", "b/two.py": "b3", COMPANIONS[0]: "{}"})
    status, body = w.committed(head)
    assert status == 200 and body["scope"]["result"] == "pass" and body["scope"]["companions"] == 1
    assert gate(w)["would_refuse"] is False and gate(w)["result"] == "pass"
    assert w.advance("pr")[0] == 200
    w.merge(7)
    status, body = w.merged_main(7)
    assert status == 200 and body["scope"]["result"] == "pass" and w.task["status"] == "merged-main"
    assert sorted(w.task["scope_evidence"]) == [f"{REPO}|committed", f"{REPO}|merged-main"]


def test_a_file_without_an_owner_is_named_in_stage_a_and_refused_in_stage_b(world):
    for stage, expected in (("A", 200), ("B", 409)):
        w = world("enforce", stage).ready()
        answer = w.committed(w.push({"a/one.py": "a2", "nowhere/x.py": "x"}))
        assert answer[0] == expected
        if stage == "B":
            _, code, env = envelope(answer)
            assert code == "SCOPE_UNOWNED" and env["details"]["unowned_paths"] == ["nowhere/x.py"]
        else:
            assert answer[1]["scope"]["unowned"] == 1


@pytest.mark.parametrize("change", [{"b/two.py": None}, {"b/two.py": None, "a/two.py": "b2"}], ids=["deleted", "moved in"])
def test_deleting_or_moving_a_foreign_file_is_outside_too(world, change):
    w = world("enforce").ready()
    _, code, env = envelope(w.committed(w.push(change)))
    assert code == "SCOPE_OUTSIDE" and env["details"]["outside_paths"] == [{"path": "b/two.py", "owner": "comp-b"}]


def test_a_task_that_was_never_pinned_must_be_checked_out_again(world):
    w = world("enforce").ready()
    del w.task["checkout_components"]
    status, code, env = envelope(w.committed(w.push({"a/one.py": "a2"})))
    assert (status, code) == (409, "SCOPE_NOT_PINNED") and "scope_latch" not in w.task
    assert w.checkout()[0] == 200 and w.advance("coding-complete")[0] == 200
    assert w.committed(w.hub.refs[BRANCH])[0] == 200


@pytest.mark.parametrize("breakage", ["github down", "manifest unreadable", "too large"])
def test_a_change_set_that_cannot_be_read_is_never_a_pass(world, breakage):
    w = world("enforce").ready()
    head = w.push({f"a/f{i}.py": "x" for i in range(301)} if breakage == "too large" else {"a/one.py": "a2"})
    if breakage == "github down":
        real = w.hub.handle
        w.hub.handle = lambda m, p, b: (502, {}) if "/compare/" in p else real(m, p, b)
    elif breakage == "too large":
        w.hub.truncated = True
    else:
        real_get = w.tables.get_item

        def get_item(**kwargs):
            if kwargs["Key"].get("component_id", {}).get("S") == co.manifest_key(REPO):
                raise RuntimeError("down")
            return real_get(**kwargs)

        w.tables.get_item = get_item
    status, code, env = envelope(w.committed(head))
    assert (status, code) == (503, "SCOPE_CHANGE_SET_UNAVAILABLE") and env["details"]["reason"]
    assert "scope_latch" not in w.task and "commit_complete_id" not in w.task  # not judged is not a fault of the task


def test_a_change_of_301_files_is_read_from_the_trees(world):
    w = world("enforce").ready()
    status, body = w.committed(w.push({f"a/f{i}.py": "x" for i in range(301)}))
    assert status == 200 and body["scope"]["files"] == 301


def test_a_refusal_names_fifty_files_and_counts_all(world):
    w = world("enforce").ready()
    _, _, env = envelope(w.committed(w.push({f"b/f{i:02}.py": "x" for i in range(60)})))
    assert env["details"]["outside_count"] == 60 and len(env["details"]["outside_paths"]) == 50
    assert "(and 10 more)" in env["message"]
    w.mode("observe")
    _, body = w.committed(w.hub.refs[BRANCH])
    assert body["scope"]["outside"] == 60 and len(body["scope"]["outside_paths"]) == 50


def test_other_peoples_work_merged_into_the_branch_is_not_this_tasks_change(world):
    w = world("enforce").ready()
    mine = w.push({"a/one.py": "a2"})
    w.tip = w.hub.change(w.tip, {"b/two.py": "theirs"}, "v4/main")
    synced = w.hub.change(mine, {"b/two.py": "theirs"}, BRANCH, w.tip)
    status, body = w.committed(synced)
    assert status == 200 and body["scope"]["files"] == 1


# ---------------------------------------------------------------------------
# The latch and the two ways out (0G, AT-7)
# ---------------------------------------------------------------------------


def latched(world, *components):
    w = world("enforce", components=components or ("comp-a",)).ready()
    head = w.push({"a/one.py": "a2", "b/two.py": "stray"})
    assert envelope(w.committed(head))[1] == "SCOPE_OUTSIDE"
    return w, head


def test_at7_taking_the_stray_file_out_and_pushing_clears_the_latch(world):
    w, _ = latched(world)
    clean = w.push({"b/two.py": "b2"})  # as it is at the merge base
    status, body = w.committed(clean)
    assert status == 200 and body["scope"]["result"] == "pass" and body["scope"]["files"] == 1
    assert w.task["scope_latch"] is None and w.task["status"] == "committed"
    assert w.advance("pr")[0] == 200


def test_at7_a_new_checkout_with_the_owner_clears_the_latch_and_applies_the_owners_strictness(world):
    w = world("enforce", components=["comp-docs"], transition_type="code_only").ready()
    head = w.push({"docs/d.md": "d2", "strict/s.py": "s"})
    _, _, env = envelope(w.committed(head))
    assert env["details"]["owners_needed"] == ["comp-strict"]
    w.act("checkout", {"provider": SES, "active_agent_session_id": SES}, "DELETE")
    assert w.task["scope_latch"]  # a release alone clears nothing
    status, _ = w.checkout("comp-docs", "comp-strict")
    assert status == 400 and w.task["scope_latch"]  # code_only is too weak for the owner: its own rule holds
    w.task["transition_type"] = "github_pr_deploy"
    assert w.checkout()[0] == 200
    assert w.task["scope_latch"] is None and w.task["scope_corrections"] == 1
    assert w.task["checkout_components"] == ["comp-docs", "comp-strict"]
    w.task["status"] = "in-progress"
    assert w.advance("coding-complete")[0] == 200
    assert w.committed(head)[0] == 200


def test_the_components_are_corrected_while_the_latch_holds_and_the_next_checkout_pins_them(world):
    """ENC-ISS-A46, ENC-TSK-U28-0J: the steps the refusal names, in its order."""
    w, head = latched(world)
    w.task["components"] = ["comp-a", "comp-b"]  # tracker.set, by the session that holds the task
    assert envelope(w.advance("pr"))[1] == "SCOPE_LATCHED" and w.task["checkout_components"] == ["comp-a"]
    assert w.release()[0] == 200 and w.task["scope_latch"]
    assert w.checkout()[0] == 200
    assert w.task["scope_latch"] is None and w.task["scope_corrections"] == 1
    assert w.task["checkout_components"] == ["comp-a", "comp-b"]
    assert w.advance("coding-complete")[0] == 200 and w.committed(head)[0] == 200


def test_a_latched_task_takes_no_other_step(world):
    w, head = latched(world)
    seen = len(w.calls)
    for target, over in (("in-progress", {}), ("pr", {}), ("closed", {}), ("merged-main", {"pr_id": 7, "merged_at": "2026-12-24T12:00:00Z"}),
                         ("committed", {"transition_evidence": {"commit_sha": head}}),
                         ("committed", {"transition_evidence": {"commit_sha": head.upper()}}),
                         ("committed", {"transition_evidence": {}})):
        status, code, env = envelope(w.advance(target, **over))
        assert (status, code) == (409, "SCOPE_LATCHED"), target
        assert env["details"]["latch"]["head"] == head and len(env["details"]["ways_to_clear"]) == 2
    assert len(w.calls) == seen and statuses(w) == ["in-progress", "coding-complete"]


def test_another_commit_that_fails_too_moves_the_latch(world):
    w, first = latched(world)
    second = w.push({"b/two.py": "still not mine"})
    assert envelope(w.committed(second))[1] == "SCOPE_OUTSIDE"
    assert w.task["scope_latch"]["head"] == second != first


def test_worklog_and_release_stay_open(world):
    w, _ = latched(world)
    assert w.act("log", {"provider": SES, "sci": SCI, "description": "looking into it"})[0] == 200
    assert w.act("checkout", {"provider": SES, "active_agent_session_id": SES}, "DELETE")[0] == 200


@pytest.mark.parametrize("mode", ["observe", "off", None])
def test_a_latch_holds_nobody_when_the_mode_is_not_enforce(world, mode):
    w, head = latched(world)
    w.mode(mode or "observe")
    if mode is None:
        w.tables.rows.pop(("component-registry", scope_store.mode_key(REPO)))
    assert w.committed(head)[0] == 200 and w.task["status"] == "committed"


def test_a_checkout_without_a_claim_does_not_clear_the_latch(world):
    w, _ = latched(world)
    w.mode("observe")
    w.act("checkout", {"provider": SES, "active_agent_session_id": SES}, "DELETE")
    assert w.checkout(provider="github", sci=None)[0] == 200
    assert w.task["scope_latch"]


def test_a_latch_that_is_not_stored_opens_no_way(world, caplog):
    w = world("enforce").ready()
    w.refuse_fields = {"scope_latch"}
    head = w.push({"b/two.py": "stray"})
    for _ in range(2):  # no latch holds the second try: the same change is judged again, and refused again
        status, code, env = envelope(w.committed(head))
        assert (status, code, env["details"]["not_stored"]) == (409, "SCOPE_OUTSIDE", ["scope_latch"])
    assert "reason=scope_latch:400" in caplog.text and "scope_latch" not in w.task
    assert w.advance("pr")[0] != 200 and statuses(w) == ["in-progress", "coding-complete"]
    w.refuse_fields = set()
    assert "not_stored" not in envelope(w.committed(head))[2]["details"] and w.task["scope_latch"]["head"] == head


def test_at_merged_main_a_latch_that_is_not_stored_opens_no_way_either(world):
    w = at_pr(world("enforce"), {"a/one.py": "a2"})
    w.push({"b/two.py": "stray"})
    w.merge(7)
    w.refuse_fields = {"scope_latch"}
    for _ in range(2):
        assert envelope(w.merged_main(7))[:2] == (409, "SCOPE_OUTSIDE")
    assert w.task["status"] == "pr"


def test_a_latch_that_is_not_cleared_goes_on_holding_and_the_answer_says_so(world):
    w, _ = latched(world)
    w.refuse_fields = {"scope_latch"}
    status, body = w.committed(w.push({"b/two.py": "b2"}))
    assert status == 200 and body["scope"]["not_stored"] == ["scope_latch", "scope_evidence"]
    assert envelope(w.advance("pr"))[1] == "SCOPE_LATCHED"
    w.refuse_fields = set()
    assert w.release()[0] == 200 and w.checkout()[0] == 200 and w.task["scope_latch"] is None


# ---------------------------------------------------------------------------
# merged-main: the merged pull request, and tightness (0E)
# ---------------------------------------------------------------------------


def at_pr(w, changes, *components):
    w.ready(*components)
    assert w.committed(w.push(changes))[0] == 200
    assert w.advance("pr")[0] == 200
    return w


def test_a_pinned_component_that_owns_no_changed_file_is_refused(world):
    w = at_pr(world("enforce"), {"a/one.py": "a2"}, "comp-a", "comp-b")
    w.merge(7)
    status, code, env = envelope(w.merged_main(7))
    assert (status, code) == (409, "SCOPE_COMPONENT_IDLE") and env["details"]["idle"] == ["comp-b"]
    assert w.task["status"] == "pr" and w.task["scope_latch"]["point"] == "merged-main"
    assert f"{REPO}|merged-main" not in w.task["scope_evidence"]
    assert envelope(w.merged_main(7))[1] == "SCOPE_LATCHED"
    # the way out the refusal names
    w.act("checkout", {"provider": SES, "active_agent_session_id": SES}, "DELETE")
    w.task["status"] = "pr"
    assert w.checkout("comp-a")[0] == 200 and w.task["scope_latch"] is None


def in_step(w):
    """A branch of its own commits whose files are those of the branch it is merged into: what a sync merges."""
    ours = w.push({"a/one.py": "a2"})
    w.tip = w.hub.change(w.tip, {"a/one.py": "a2"}, "v4/main")  # the same change came in another way
    return w.hub.commit(w.hub.files_of(w.tip), (w.tip, ours), branch=BRANCH)


@pytest.mark.parametrize("pinned", [("comp-a",), ("comp-a", "comp-b", "comp-docs")], ids=["one", "several"])
@pytest.mark.parametrize("make", [in_step, lambda w: w.push({})], ids=["sync", "empty commit"])
def test_a_merge_that_changes_no_file_passes(world, caplog, make, pinned):
    """ENC-TSK-U28-0H: ENC-TSK-U05-0O and U05-0P merged two such pull requests; under refusal they could not go on."""
    caplog.set_level(logging.INFO)
    w = world("enforce", "B").ready(*pinned)
    assert w.committed(make(w))[0] == 200 and w.advance("pr")[0] == 200
    w.merge(7)
    status, body = w.merged_main(7)
    assert status == 200 and w.task["status"] == "merged-main" and w.task.get("scope_latch") is None
    assert (body["scope"]["result"], body["scope"]["codes"], body["scope"]["files"]) == ("pass", [], 0)
    stored = w.task["scope_evidence"][f"{REPO}|merged-main"]
    assert (stored["result"], stored["files"], stored["pinned"]) == ("pass", 0, sorted(pinned))
    assert "point=merged-main" in scope_lines(caplog)[-1] and "result=pass would_refuse=false" in scope_lines(caplog)[-1]


def test_one_changed_file_is_enough_to_ask_what_every_component_owns(world):
    w = world("enforce").ready("comp-a", "comp-b")
    in_step(w)
    assert w.committed(w.push({"a/two.py": "n"}))[0] == 200 and w.advance("pr")[0] == 200
    w.merge(7)
    _, code, env = envelope(w.merged_main(7))
    assert code == "SCOPE_COMPONENT_IDLE" and env["details"]["idle"] == ["comp-b"]


def test_a_pull_request_whose_change_cannot_be_told_is_not_an_empty_one(world):
    """Both bases hold the head already and its last commit changes nothing: what the others changed was not read."""
    w = world("enforce").ready("comp-a", "comp-b")
    w.push({"a/one.py": "a2"})
    head = w.push({})
    assert w.committed(head)[0] == 200 and w.advance("pr")[0] == 200
    w.hub.refs["v4/main"] = head  # the head is on the branch before GitHub calls the pull request merged
    w.merge(7, head=head)
    status, code, env = envelope(w.merged_main(7))
    assert (status, code, env["details"]["reason"]) == (503, "SCOPE_CHANGE_SET_UNAVAILABLE", "pull:head_in_base")
    assert w.task["status"] == "pr" and not w.task.get("scope_latch")


# ---------------------------------------------------------------------------
# Tasks in work when the repository started to refuse (R5.2, ENC-TSK-U28-0E)
# ---------------------------------------------------------------------------


def moment(days):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + days * 86400))


def exemption(*tasks, since=-1, end=13):
    return {"exempt_tasks": list(tasks), "enforce_since": moment(since), "exempt_until": moment(end)}


def test_a_task_in_work_at_the_switch_finishes_as_under_log_only(world, caplog):
    caplog.set_level(logging.INFO)
    given = exemption(TASK)
    end = given["exempt_until"]
    w = world()
    for repo in (REPO, scope_store.NO_REPO):
        w.mode("enforce", "A", repo, **given)
    status, body = w.checkout("comp-a", "comp-b", "comp-their-docs")
    assert status == 200 and (body["scope"]["mode"], body["scope"]["exempt_until"]) == ("observe", end)
    assert w.advance("coding-complete")[0] == 200
    status, body = w.committed(w.push({"a/one.py": "a2", "docs/d.md": "stray"}))
    assert status == 200 and body["scope"]["would_refuse"] is True and body["scope"]["exempt_until"] == end
    assert gate(w)["exempt_until"] == end and gate(w)["mode"] == "observe"
    assert w.advance("pr")[0] == 200
    w.merge(7)
    assert w.merged_main(7)[0] == 200 and not w.task.get("scope_latch")
    w.task["status"] = "deploy-success"
    assert w.close()[0] == 200
    lines = scope_lines(caplog)
    assert {re.search(r"point=(\S+)", line)[1] for line in lines} == {
        sg.CHECKOUT, sg.COMMITTED, sg.PR_GATE, sg.MERGED, sg.CLOSED}
    assert all("mode=observe" in line and f"exempt_until={end}" in line for line in lines)


@pytest.mark.parametrize("given", [
    exemption("PRJ-TSK-2"), exemption(TASK, since=-15, end=-1), {}, {"exempt_tasks": [TASK]},
], ids=["another task", "ended", "no list", "no end"])
def test_every_other_task_is_refused(world, given):
    w = world()
    w.mode("enforce", **given)
    w.ready()
    status, code, env = envelope(w.committed(w.push({"b/two.py": "stray"})))
    assert (status, code) == (409, "SCOPE_OUTSIDE") and "exempt_until" not in env["details"]


def test_a_task_closed_after_the_switch_and_opened_again_is_a_new_one(world):
    w = world(closed_at=moment(0))
    w.mode("enforce", **exemption(TASK))
    w.ready()
    assert envelope(w.committed(w.push({"b/two.py": "stray"})))[1] == "SCOPE_OUTSIDE"


@pytest.mark.parametrize("how", ["merge", "squash"])
def test_the_base_is_the_branch_as_it_was_when_the_pull_request_was_merged(world, how):
    w = at_pr(world("enforce"), {"a/one.py": "a2"})
    opened_on = w.tip
    # others land work, and the branch takes it in before it is merged: base.sha of the pull request stays behind
    w.tip = w.hub.change(w.tip, {"b/two.py": "theirs"}, "v4/main")
    synced = w.hub.change(w.hub.refs[BRANCH], {"b/two.py": "theirs"}, BRANCH, w.tip)
    assert w.committed(synced)[0] == 200 and w.advance("pr")[0] == 200
    w.merge(7, how=how, base_sha=opened_on)
    status, body = w.merged_main(7)
    assert status == 200 and body["scope"]["result"] == "pass" and body["scope"]["files"] == 1
    assert w.task["scope_evidence"][f"{REPO}|merged-main"]["merge_base"] == w.tip


def test_a_file_that_came_in_after_committed_is_refused_at_merged_main(world):
    w = at_pr(world("enforce"), {"a/one.py": "a2"})
    w.push({"b/late.py": "pushed after the verdict"})
    w.merge(7)
    _, code, env = envelope(w.merged_main(7))
    assert code == "SCOPE_OUTSIDE" and env["details"]["outside_paths"] == [{"path": "b/late.py", "owner": "comp-b"}]


def test_a_component_that_works_in_another_repository_of_the_task_is_not_idle(world):
    w = at_pr(world("enforce"), {"a/one.py": "a2"}, "comp-a", "comp-far")
    w.merge(7)
    w.task["scope_evidence"][f"{OTHER}|committed"] = {"owners": {"comp-far": 3}, "result": "pass"}
    status, body = w.merged_main(7)
    assert status == 200 and body["scope"]["result"] == "pass" and body["scope"]["idle"] == ["comp-far"]


def test_at10_a_documentation_component_of_another_project_is_idle(world):
    w = world("enforce")
    w.registry({"comp-a": ("code", [f"{REPO}:a/**"]), "comp-their-docs": ("documentation", [f"{OTHER}:docs/**"])})
    at_pr(w, {"a/one.py": "a2"}, "comp-a", "comp-their-docs")
    w.merge(7)
    assert envelope(w.merged_main(7))[1] == "SCOPE_COMPONENT_IDLE"


# ---------------------------------------------------------------------------
# closed: documentation components of another project (I7, AT-10)
# ---------------------------------------------------------------------------

FOREIGN = "DOCUMENTATION_COMPONENT_FOREIGN"


def at_close(world, mode, *components, arc="no_code", repo_mode="enforce", **task):
    """One step before the close, with the row for checks that have no repository in ``mode``."""
    w = world(repo_mode, components=list(components), transition_type=arc, **task)
    if mode:
        w.mode(mode, repo=scope_store.NO_REPO)
    w.task.update(status="coding-complete" if arc == "no_code" else "deploy-success", active_agent_session=True,
                  active_agent_session_id=SES)
    return w


@pytest.mark.parametrize("arc", ["no_code", "github_pr_deploy"])
@pytest.mark.parametrize("theirs", ["comp-their-docs", "comp-their-meta"])
def test_at10_no_task_closes_under_another_projects_documentation_component(world, caplog, theirs, arc):
    caplog.set_level(logging.INFO)
    w = at_close(world, "enforce", "comp-docs", theirs, arc=arc)
    status, code, env = envelope(w.close())
    assert (status, code) == (409, FOREIGN) and w.patches == [] and w.task["active_agent_session"] is True
    assert env["details"]["components"] == [{"component_id": theirs, "project_id": "other"}]
    assert theirs in env["message"] and "comp-docs" not in env["message"]
    assert scope_lines(caplog) == [
        f"[SCOPE] point=closed mode=enforce stage=A repo=* task=PRJ-TSK-1 result=fail would_refuse=true codes={FOREIGN} "
        f"files=- outside=- unowned=- reason={theirs}"
    ]


def test_at10_a_pinned_one_counts_too_after_the_list_was_changed(world):
    w = at_close(world, "enforce", "comp-docs", checkout_components=["comp-their-docs"])
    assert envelope(w.close())[1] == FOREIGN


def test_at10_the_way_the_refusal_names_leads_to_the_close(world):
    w = at_close(world, "enforce", "comp-their-docs", checkout_components=["comp-their-docs"])
    _, _, env = envelope(w.close())
    way, = env["details"]["ways_to_clear"]
    assert [word in way for word in ("set its components", "release the task", "check it out again", "status as it is", "component.propose")] == [True] * 5
    w.task["components"] = ["comp-docs"]  # tracker.set, by the session that holds the task
    assert envelope(w.close())[1] == FOREIGN  # the pinned list still names the other one
    w.release()
    w.refuse_fields = {"status"}  # the real tracker: a checkout does not take coding-complete back to in-progress
    assert w.checkout()[0] == 200 and w.task["status"] == "coding-complete"
    w.refuse_fields = set()
    assert w.close()[0] == 200 and w.task["status"] == "closed"


@pytest.mark.parametrize("mode", [None, "observe", "off"])
def test_at10_the_close_follows_the_row_without_a_repository_not_the_repositorys(world, caplog, mode):
    caplog.set_level(logging.INFO)
    w = at_close(world, mode, "comp-their-docs", repo_mode="enforce")
    status, body = w.close()
    assert status == 200 and w.task["status"] == "closed" and "scope" not in body
    assert [line for line in scope_lines(caplog) if FOREIGN in line and "would_refuse=true" in line] == (
        [] if mode == "off" else scope_lines(caplog))
    assert len(scope_lines(caplog)) == (0 if mode == "off" else 1)


def test_at10_the_projects_own_and_a_code_component_of_another_project_pass(world, caplog):
    caplog.set_level(logging.INFO)
    for more in ({"project_id": "other"}, {"project_id": ""}):
        w = at_close(world, "enforce", "comp-docs", "comp-x", "comp-gone", arc="github_pr_deploy")
        w.registry({"comp-docs": ("documentation", []), "comp-x": ("code" if more["project_id"] else "documentation", [], more)})
        w.patch.setattr("checkout_service_u27._enforce_registered_components", lambda *_a, **_k: None)  # comp-gone has no row
        assert w.close()[0] == 200
        assert "point=closed" in scope_lines(caplog)[-1] and "result=pass would_refuse=false" in scope_lines(caplog)[-1]


@pytest.mark.parametrize("bad", ["raises", "hangs"])
def test_at10_a_read_that_fails_refuses_no_close(world, caplog, bad):
    w = at_close(world, "enforce", "comp-their-docs")
    never = threading.Event()
    w.patch.setitem(sg.READ_SECONDS, "enforce", 0.2)
    seen = []

    class Reads:
        """The gate's own client: the mode row is read, then the component's row is not."""

        def get_item(self, **kwargs):
            if "ownership-mode" in str(kwargs["Key"]):
                return w.tables.get_item(**kwargs)
            seen.append(kwargs["Key"])
            if bad == "raises":
                raise RuntimeError("secret text")
            never.wait(2)

    w.patch.setattr("checkout_service_u27._scope_ddb", Reads())
    started = time.monotonic()
    status, _ = w.close()
    never.set()
    assert status == 200 and w.task["status"] == "closed" and seen and time.monotonic() - started < 1.5
    assert "[SCOPE] error=components_unreadable point=closed task=PRJ-TSK-1" in caplog.text and "secret text" not in caplog.text


def test_at10_a_close_that_fails_its_own_gate_answers_as_before(world):
    w = at_close(world, "enforce", "comp-their-docs")
    status, code, _ = envelope(w.advance("closed"))
    assert status == 400 and code != FOREIGN


def test_at11_the_stored_evidence_gives_the_same_verdict_again_and_names_no_file(world):
    w = at_pr(world("observe"), {"a/one.py": "a2", "b/two.py": "stray", "zz/none.py": "u", COMPANIONS[0]: "{}"}, "comp-a", "comp-docs")
    w.merge(7)
    assert w.merged_main(7)[0] == 200
    evidence = w.task["scope_evidence"]
    assert len(evidence) == 2 and not re.search(r"one\.py|two\.py|none\.py|dictionary", json.dumps(evidence))
    manifest = scope_store.load_manifest(w.tables, "component-registry", REPO)
    for key, stored in evidence.items():
        repo, point = key.split("|")
        change = scope_store.read_change_set(lambda p: w.hub.handle("GET", p, None), repo, stored["head"], base=stored["merge_base"])
        again = sv.verdict(manifest, stored["pinned"], change["paths"], repo=repo, merge_base=change["merge_base"],
                           head=stored["head"], stage=stored["stage"], tightness=point == "merged-main")
        assert sv.evidence(again, point=point, mode=stored["mode"], computed_at=stored["computed_at"]) == stored
    assert evidence[f"{REPO}|merged-main"]["codes"] == ["SCOPE_COMPONENT_IDLE", "SCOPE_OUTSIDE"]


# ---------------------------------------------------------------------------
# The pull request gate (0F) and the surgical class (0J)
# ---------------------------------------------------------------------------


def test_at5_the_same_change_pushed_with_plain_git_fails_the_pull_request_gate(world):
    w = world("enforce").ready()
    assert w.committed(w.push({"a/one.py": "a2"}))[0] == 200
    assert gate(w)["would_refuse"] is False
    w.push({"b/two.py": "stray"})  # plain git, after the commit id was given
    scope = gate(w)
    assert scope["mode"] == "enforce" and scope["would_refuse"] is True and scope["codes"] == ["SCOPE_OUTSIDE"]
    assert "b/two.py" in scope["message"] and "comp-b" in scope["message"]
    assert scope["detail"]["outside_paths"] == [{"path": "b/two.py", "owner": "comp-b"}]
    assert scope["stage"] == "A" and "scope_latch" not in w.task  # it reads, and writes nothing


def test_the_gate_answer_without_a_query_is_the_one_from_before(world):
    w = world("enforce").ready()
    w.committed(w.push({"a/one.py": "a2"}))
    cci = w.task["commit_complete_id"]
    fields = {"valid", "token_id", "token_type", "task_id", "project_id", "created_at"}
    for query in (None, {}, {"repo": REPO}, {"head": w.tip}, {"other": "x"}):
        status, body = w.call("GET", f"/validate/commit-complete/{cci}", query=query)
        assert status == 200 and set(body) == fields


def test_the_gate_judges_only_a_valid_commit_id(world):
    w = world("enforce").ready()
    seen = len(w.calls)
    for cci in ("CCI-" + "f" * 32, "nonsense"):
        status, body = w.call("GET", f"/validate/commit-complete/{cci}", query={"repo": REPO, "head": w.tip, "base": "main"})
        assert status in (400, 404) and "scope" not in body
    assert len(w.calls) == seen


@pytest.mark.parametrize("case", ["not pinned", "no task", "head unknown", "base unknown", "bad head", "off"])
def test_the_gate_says_why_it_could_not_judge_and_still_answers_200(world, case):
    w = world("enforce").ready()
    w.committed(w.push({"a/one.py": "a2"}))
    head, base = None, "v4/main"
    if case == "not pinned":
        del w.task["checkout_components"]
    elif case == "no task":
        w.patch.setattr("checkout_service_u27._get_task", lambda *_a: (503, {}))
    elif case == "head unknown":
        head = "e" * 40
    elif case == "base unknown":
        base = "no-such-branch"
    elif case == "bad head":
        head = "main; rm -rf /"
    else:
        w.mode("off")
    scope = gate(w, head=head, base=base)
    if case == "off":
        assert scope["would_refuse"] is False and scope["mode"] == "off"
    else:
        assert scope["would_refuse"] is True and scope["message"]
        assert scope["codes"] == ["SCOPE_NOT_PINNED" if case == "not pinned" else "SCOPE_CHANGE_SET_UNAVAILABLE"]


def test_the_gate_names_at_most_500_files_of_a_kind(world):
    w = world("observe").ready()
    w.committed(w.push({f"b/f{i:03}.py": "x" for i in range(600)}))
    scope = gate(w)
    assert scope["outside"] == 600 and len(scope["detail"]["outside_paths"]) == 500


def test_a_surgical_pull_request_to_main_is_judged_against_main(world):
    w = world("enforce").ready()
    head = w.push({"a/one.py": "fix", "b/two.py": "stray"}, parent=w.start, branch="surgical/fix")
    assert envelope(w.committed(head))[1] == "SCOPE_OUTSIDE"
    good = w.push({"a/one.py": "fix"}, parent=w.start, branch="surgical/fix2")
    status, body = w.committed(good)
    assert status == 200 and body["scope"]["files"] == 1
    assert gate(w, head=good, base="main")["would_refuse"] is False
    assert gate(w, head=head, base="main")["would_refuse"] is True


def test_the_workflow_asks_about_every_pull_request_but_a_sync_or_a_promotion():
    text = open(os.path.join(HERE, "..", "..", "..", ".github", "workflows", "pr-commit-gate.yml")).read()
    step = text.split("- name: Validate commit-complete-id with checkout service", 1)[1].split("- name:", 1)[0]
    condition = re.search(r"^\s+if: (.*)$", step, re.M).group(1)
    assert condition == "steps.classify.outputs.auto_sync != 'true' && steps.classify.outputs.promote != 'true'"
    assert re.search(r"auto_sync=false\"\s+echo \"promote=false\"\s+echo \"surgical=true\"", text)


# ---------------------------------------------------------------------------
# Nobody passes by leaving something out (0K, BRD R4.8)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("extra", [
    {"scope": "off"}, {"mode": "off"}, {"scope_mode": "observe"}, {"user_initiated": True}, {"force": True}, {"skip_scope": True},
    {"transition_evidence": {"user_initiated": True}}, {"transition_evidence": {"surgical": True, "promote": True}},
    {"transition_evidence": {"scope_evidence": {}, "checkout_components": ["comp-b"]}}, {"components": ["comp-b"]},
    {"checkout_components": ["comp-a", "comp-b"]}, {"transition_type": "no_code"},
])
def test_no_field_of_a_request_switches_the_verdict_off(world, extra):
    w = world("enforce").ready()
    head = w.push({"b/two.py": "stray"})
    evidence = {"commit_sha": head, **extra.get("transition_evidence", {})}
    status, code, _ = envelope(w.advance("committed", **{**extra, "transition_evidence": evidence}))
    assert (status, code) == (409, "SCOPE_OUTSIDE") and w.task["status"] == "coding-complete"


@pytest.mark.parametrize("name", ["example-org/unknown", "example-org/example-repo.git", "example-org/example-repo#x", "example-org/secret"])
def test_no_other_spelling_of_the_repository_switches_the_verdict_off(world, name):
    w = world("enforce").ready()
    w.patch.setattr("checkout_service_u27._validate_commit", lambda *_a: (True, ""))  # as if GitHub took the name
    w.mode("enforce", repo="example-org/secret")
    owner, repo = name.split("/")
    answer = w.committed(w.push({"b/two.py": "stray"}), evidence={"owner": owner, "repo": repo})
    assert envelope(answer)[1] in ("SCOPE_CHANGE_SET_UNAVAILABLE", "SCOPE_OUTSIDE") and w.task["status"] == "coding-complete"


@pytest.mark.parametrize("who", ["no claim", "another session", "no session", "nobody holds the task"])
def test_an_advance_without_the_holders_claim_is_refused_in_enforce(world, who):
    w = world("enforce").ready()
    w.claim(SCI2, SES2)
    w.tables.put("agent-sessions", SES2, {"session_id": SES2, "status": "claimed", "created_at": "2026-12-24T00:00:00Z"})
    w.patch.setattr("checkout_service_u27._validate_sci_gate", lambda *a, **k: None)
    head = w.push({"a/one.py": "a2"})
    over = {"no claim": {"sci": None}, "another session": {"provider": SES2, "sci": SCI2}, "no session": {"provider": "github", "sci": SCI}}
    if who == "nobody holds the task":
        w.task.update(active_agent_session=False)
    status, code, _ = envelope(w.committed(head, **over.get(who, {})))
    assert status in (403, 409) and w.task["status"] == "coding-complete" and "commit_complete_id" not in w.task
    if who == "no claim":
        assert code == "SCOPE_CLAIM_REQUIRED"


def test_a_session_from_before_the_claims_gets_no_pass(world):
    """The older gate lets a session made before the claims existed go without one; the scope verdict does not."""
    w = world("enforce")
    w.patch.setattr("checkout_service_u27._validate_sci_gate", lambda *a, **k: None)
    assert envelope(w.checkout(sci=None))[:2] == (403, "SCOPE_CLAIM_REQUIRED")


def test_the_answers_of_the_gate_do_not_hold_the_claim(world):
    w = world("observe").ready()
    _, body = w.committed(w.push({"a/one.py": "a2"}))
    assert SCI not in json.dumps(body) and SCI not in json.dumps([w.task, w.patches, w.worklog])
