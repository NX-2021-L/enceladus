"""ENC-TSK-U27-0A and 0I: the scope verdict (build contract DOC-BAB9E188BDBD section 5).

AT-8, the verdict half of AT-4 and AT-7, AT-11 on the pure function, and stages A and B
(R4.7). Ownership rows are compiled by the real S1 module. No AWS, no network.

Run: python3 -m pytest test_scope_verdict_u27.py -q
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import random
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import scope_verdict as sv  # noqa: E402
import component_ownership as co  # noqa: E402  (on sys.path once scope_verdict is imported)

REPO = "Example-Org/Example-Repo"
BASE, HEAD = "a" * 40, "b" * 40
DICTIONARY = "backend/api/governance_data_dictionary.json"


def row(component_id, *claims, **extra):
    return {"component_id": component_id, "lifecycle_status": "production",
            "ownership_claims": [f"{REPO}:{c}" for c in claims], **extra}


ROWS = [
    row("comp-checkout", "backend/checkout/**"),
    row("comp-tracker", "backend/tracker/**"),
    row("comp-tools", "tools/*"),
    row("comp-api", "backend/api/**"),
    row("comp-docs", required_transition_type="documentation"),
]
MANIFEST = co.compile_manifest(REPO, ROWS, [{"path": DICTIONARY, "rule": "agents.md 3.11"}])
EMPTY = {"claims": [], "companions": [], "manifest_hash": None}


def judge(pinned, paths, manifest=MANIFEST, stage="A", **kwargs):
    return sv.verdict(manifest, pinned, paths, repo=REPO, merge_base=BASE, head=HEAD, stage=stage, **kwargs)


# ---------------------------------------------------------------------------
# The result
# ---------------------------------------------------------------------------


def test_result_has_the_contract_fields_and_counts_add_up():
    result = judge(["comp-tools", "comp-checkout", "comp-checkout"],
                   ["tools/fix.py", "backend/checkout/x.py", "backend/tracker/y.py", "README.md", DICTIONARY])
    assert list(result) == ["v", "repo", "manifest_hash", "merge_base", "head", "pinned", "change_set_hash", "files",
                            "companions", "owners", "unowned", "outside", "idle", "stage", "result", "codes", "detail"]
    assert result["v"] == 1
    assert result["repo"] == REPO.lower()
    assert result["manifest_hash"] == MANIFEST["manifest_hash"]
    assert (result["merge_base"], result["head"]) == (BASE, HEAD)
    assert result["pinned"] == ["comp-checkout", "comp-tools"]
    assert result["owners"] == {"comp-checkout": 1, "comp-tools": 1, "comp-tracker": 1}
    assert (result["files"], result["companions"], result["unowned"], result["outside"]) == (5, 1, 1, 1)
    assert result["files"] == result["companions"] + result["unowned"] + sum(result["owners"].values())
    assert result["detail"] == {
        "outside_paths": [{"path": "backend/tracker/y.py", "owner": "comp-tracker"}],
        "unowned_paths": ["README.md"],
        "companion_paths": [DICTIONARY],
    }
    assert (result["result"], result["codes"]) == ("fail", [sv.SCOPE_OUTSIDE])


@pytest.mark.parametrize("stage", ["A", "B"])
def test_at8_pinned_components_and_a_companion_path_pass(stage):
    result = judge(["comp-checkout", "comp-tools"], ["backend/checkout/x.py", "tools/fix.py", DICTIONARY],
                   stage=stage, tightness=True)
    assert (result["result"], result["codes"]) == ("pass", [])
    assert result["companions"] == 1 and result["outside"] == 0 and result["idle"] == []
    assert sv.refusal(result, task_id="ENC-TSK-1", point="merged-main") is None


def test_companion_owned_by_an_unpinned_component_is_left_out():
    # the dictionary lies inside comp-api's claim; the companion list takes it out of the check
    assert judge(["comp-checkout"], ["backend/checkout/x.py", DICTIONARY], stage="B")["result"] == "pass"
    assert judge(["comp-checkout"], ["backend/checkout/x.py", "backend/api/other.py"])["codes"] == [sv.SCOPE_OUTSIDE]


def test_at4_a_documentation_component_does_not_carry_a_code_file():
    result = judge(["comp-docs"], ["backend/checkout/lambda_function.py"])
    assert result["codes"] == [sv.SCOPE_OUTSIDE]
    said = sv.refusal(result, task_id="ENC-TSK-1", point="committed")
    assert said["code"] == sv.SCOPE_OUTSIDE
    assert "backend/checkout/lambda_function.py (owned by comp-checkout)" in said["message"]
    assert said["details"]["outside_paths"] == [{"path": "backend/checkout/lambda_function.py", "owner": "comp-checkout"}]


def test_at7_verdict_passes_once_the_stray_file_is_gone_or_its_owner_is_pinned():
    stray = ["backend/checkout/x.py", "backend/tracker/y.py"]
    assert judge(["comp-checkout"], stray)["result"] == "fail"
    assert judge(["comp-checkout"], stray[:1])["result"] == "pass"
    assert judge(["comp-checkout", "comp-tracker"], stray)["result"] == "pass"


# ---------------------------------------------------------------------------
# Stages (R4.7)
# ---------------------------------------------------------------------------


def test_stage_a_lists_an_unowned_file_and_stage_b_fails_it():
    paths = ["backend/checkout/x.py", "nobody/owns.py"]
    a = judge(["comp-checkout"], paths, stage="A")
    b = judge(["comp-checkout"], paths, stage="B")
    assert (a["result"], a["codes"], a["unowned"]) == ("pass", [], 1)
    assert a["detail"]["unowned_paths"] == ["nobody/owns.py"]
    assert (b["result"], b["codes"], b["unowned"]) == ("fail", [sv.SCOPE_UNOWNED], 1)


@pytest.mark.parametrize("stage", ["A", "B"])
def test_a_file_of_an_unpinned_component_fails_in_both_stages(stage):
    assert sv.SCOPE_OUTSIDE in judge(["comp-checkout"], ["backend/tracker/y.py"], stage=stage)["codes"]


def test_an_unknown_stage_is_stage_a():
    result = judge(["comp-checkout"], ["nobody/owns.py"], stage="enforce")
    assert (result["stage"], result["result"]) == ("A", "pass")


def test_a_repository_without_a_manifest():
    a = judge(["comp-checkout"], ["any/file.py"], manifest=None)
    b = judge(["comp-checkout"], ["any/file.py"], manifest=EMPTY, stage="B")
    assert a["manifest_hash"] is None and a["unowned"] == 1 and a["result"] == "pass"
    assert b["codes"] == [sv.SCOPE_UNOWNED]


def test_both_codes_are_sorted():
    result = judge(["comp-checkout"], ["backend/tracker/y.py", "nobody/owns.py"], stage="B", tightness=True)
    assert result["codes"] == [sv.SCOPE_COMPONENT_IDLE, sv.SCOPE_OUTSIDE, sv.SCOPE_UNOWNED]
    assert sv.refusal(result, task_id="ENC-TSK-1", point="merged-main")["code"] == sv.SCOPE_OUTSIDE


# ---------------------------------------------------------------------------
# Tightness (I6 b)
# ---------------------------------------------------------------------------


def test_an_idle_component_is_listed_always_and_fails_only_with_tightness():
    loose = judge(["comp-checkout", "comp-tracker"], ["backend/checkout/x.py"])
    tight = judge(["comp-checkout", "comp-tracker"], ["backend/checkout/x.py"], tightness=True)
    assert (loose["idle"], loose["result"]) == (["comp-tracker"], "pass")
    assert (tight["idle"], tight["codes"]) == (["comp-tracker"], [sv.SCOPE_COMPONENT_IDLE])
    assert "comp-tracker" in sv.refusal(tight, task_id="ENC-TSK-1", point="merged-main")["message"]


@pytest.mark.parametrize("pinned", [["comp-checkout"], ["comp-checkout", "comp-tracker"], ["comp-unknown"]])
def test_a_merge_without_a_changed_file_makes_no_component_idle(pinned):
    """ENC-TSK-U28-0H: a sync of one branch into another changes no file."""
    empty = judge(pinned, [], tightness=True)
    assert (empty["result"], empty["codes"], empty["idle"]) == ("pass", [], sorted(pinned))
    assert empty["files"] == 0
    # one file, a companion included, is a change again
    for path in ("backend/checkout/x.py", DICTIONARY, "nobody/owns.py"):
        assert sv.SCOPE_COMPONENT_IDLE in judge(["comp-checkout", "comp-web"], [path], tightness=True)["codes"], path


def test_a_component_that_owns_files_in_another_repository_is_not_idle():
    result = judge(["comp-checkout", "comp-web"], ["backend/checkout/x.py"], tightness=True,
                   elsewhere=["comp-web", "comp-not-pinned"])
    assert (result["result"], result["idle"], result["elsewhere"]) == ("pass", ["comp-web"], ["comp-web"])
    both = judge(["comp-checkout", "comp-web", "comp-tools"], ["backend/checkout/x.py"], tightness=True,
                 elsewhere=["comp-web"])
    assert both["codes"] == [sv.SCOPE_COMPONENT_IDLE]
    refused = sv.refusal(both, task_id="ENC-TSK-1", point="merged-main")
    assert refused["details"]["idle"] == ["comp-tools"]


def test_owning_a_changed_companion_file_is_not_idle():
    result = judge(["comp-api"], [DICTIONARY], tightness=True)
    assert (result["result"], result["idle"], result["owners"]) == ("pass", [], {})


# ---------------------------------------------------------------------------
# AT-11: the same inputs, the same bytes
# ---------------------------------------------------------------------------


def test_change_set_hash_is_the_sha256_of_the_sorted_canonical_list():
    paths = ["b/y.py", "a/ü.py", "b/y.py"]
    expected = hashlib.sha256('["a/ü.py","b/y.py"]'.encode("utf-8")).hexdigest()
    assert sv.change_set_hash(paths) == expected
    assert sv.change_set_hash(reversed(paths)) == expected
    assert sv.change_set_hash([]) == hashlib.sha256(b"[]").hexdigest()


def test_at11_input_order_and_repeats_change_nothing():
    paths = ["tools/fix.py", "backend/tracker/y.py", "nobody/b", "nobody/a", "backend/checkout/x.py", DICTIONARY]
    pinned = ["comp-tools", "comp-checkout", "comp-api"]
    first = json.dumps(judge(pinned, paths, stage="B", tightness=True))
    shuffler = random.Random(7)
    for _ in range(20):
        claims = list(MANIFEST["claims"])
        shuffler.shuffle(claims)
        manifest = {**MANIFEST, "claims": claims}
        again = judge(shuffler.sample(pinned, 3) + pinned[:1], shuffler.sample(paths, len(paths)) + paths[:2],
                      manifest=manifest, stage="B", tightness=True)
        assert json.dumps(again) == first


# ---------------------------------------------------------------------------
# The stored form, the refusal and the latch
# ---------------------------------------------------------------------------


def test_evidence_holds_no_file_name():
    paths = ["backend/checkout/secret_name.py", "backend/tracker/other_name.py", "nobody/third_name", DICTIONARY]
    result = judge(["comp-checkout"], paths, stage="B")
    stored = sv.evidence(result, point="committed", mode="observe", computed_at="2026-12-24T00:00:00Z")
    assert set(stored) == {k for k in result if k != "detail"} | {"mode", "would_refuse", "computed_at"}
    assert stored["mode"] == "observe" and stored["would_refuse"] is True
    assert stored["computed_at"] == "2026-12-24T00:00:00Z"
    text = json.dumps(stored)
    for part in ("secret_name", "other_name", "third_name", "dictionary", ".py"):
        assert part not in text
    assert sv.evidence_key("O/R", "merged-main") == "o/r|merged-main"
    passed = sv.evidence(judge(["comp-checkout"], paths[:1]), point="committed", mode="enforce", computed_at="t")
    assert passed["would_refuse"] is False and "detail" not in passed


def test_latch():
    result = judge(["comp-checkout"], ["backend/tracker/y.py"])
    assert sv.latch(result, point="committed", at="2026-12-24T00:00:00Z") == {
        "repo": REPO.lower(), "head": HEAD, "point": "committed", "codes": [sv.SCOPE_OUTSIDE],
        "manifest_hash": MANIFEST["manifest_hash"], "set_at": "2026-12-24T00:00:00Z",
    }


def assert_in_order(way, first):
    """ENC-ISS-A46: the steps in the order that works. A checkout pins the list, so it is corrected before."""
    at = [way.index(step) for step in (first, "tracker.set, field components", "release the task", "check it out again")]
    assert at == sorted(at), way


def test_every_way_out_through_the_components_names_the_steps_in_the_order_that_works():
    idle = sv.refusal(judge(["comp-checkout", "comp-tracker"], ["backend/checkout/x.py"], tightness=True),
                      task_id="T", point="merged-main")
    assert_in_order(idle["details"]["ways_to_clear"][-1], "Take the components that own none of the changed files off the task.")
    latched = sv.refusal({"codes": [sv.SCOPE_LATCHED], "latch": {}}, task_id="T", point="pr")
    assert_in_order(latched["details"]["ways_to_clear"][-1], "Give the task the components that own the files.")


def test_refusal_names_fifty_files_and_the_full_count_and_both_ways_out():
    paths = [f"backend/tracker/f{n:03d}.py" for n in range(73)] + [DICTIONARY]
    said = sv.refusal(judge(["comp-checkout"], paths), task_id="ENC-TSK-9", point="committed")
    assert said["message"].startswith(f"ENC-TSK-9 at committed ({REPO.lower()}): 73 changed file(s)")
    assert "(and 23 more)" in said["message"]
    assert said["message"].count("(owned by comp-tracker)") == sv.MAX_NAMED_PATHS == 50
    assert f"Companion path(s) left out of the check: {DICTIONARY}." in said["message"]
    assert "Remove those files from the branch and push a new commit." in said["message"]
    assert_in_order(said["details"]["ways_to_clear"][1], "add the components that own the files to the task: comp-tracker.")
    details = said["details"]
    assert len(details["outside_paths"]) == 50 and details["outside_count"] == 73
    assert details["owners_needed"] == ["comp-tracker"]
    assert details["companion_paths"] == [DICTIONARY] and details["companion_count"] == 1
    assert len(details["ways_to_clear"]) == 2


def test_refusal_for_an_unowned_file_says_how_it_gets_an_owner():
    said = sv.refusal(judge(["comp-checkout"], ["nobody/owns.py"], stage="B"), task_id="T", point="committed")
    assert said["code"] == sv.SCOPE_UNOWNED
    assert "nobody/owns.py" in said["message"] and "propose a component" in said["message"]


@pytest.mark.parametrize("code,status,words", [
    (sv.SCOPE_NO_CLAIMS, 409, "has an ownership claim"),
    (sv.SCOPE_NOT_PINNED, 409, "no pinned component list"),
    (sv.SCOPE_CHANGE_SET_UNAVAILABLE, 503, "could not read the complete change set"),
    (sv.SCOPE_CLAIM_REQUIRED, 403, "session claim"),
    (sv.SCOPE_LATCHED, 409, "scope latched"),
])
def test_refusal_of_a_code_without_a_verdict(code, status, words):
    said = sv.refusal({"codes": [code]}, task_id="ENC-TSK-1", point="checkout.task")
    assert said["code"] == code and words in said["message"]
    assert sv.HTTP_STATUS[code] == status
    assert said["details"]["ways_to_clear"]


def test_refusal_carries_the_reason_and_the_latch():
    unavailable = sv.refusal({"codes": [sv.SCOPE_CHANGE_SET_UNAVAILABLE], "reason": "tree:truncated"},
                             task_id="T", point="committed")
    assert "(tree:truncated)" in unavailable["message"] and unavailable["details"]["reason"] == "tree:truncated"
    held = {"repo": "o/r", "head": HEAD, "point": "committed", "codes": [sv.SCOPE_OUTSIDE], "set_at": "t0"}
    latched = sv.refusal({"codes": [sv.SCOPE_LATCHED], "latch": held}, task_id="T", point="merged-main")
    assert "since t0" in latched["message"] and latched["details"]["latch"] == held


def test_statuses():
    assert {c: s for c, s in sv.HTTP_STATUS.items() if s != 409} == {
        sv.SCOPE_CLAIM_REQUIRED: 403, sv.SCOPE_CHANGE_SET_UNAVAILABLE: 503}
    assert len(sv.HTTP_STATUS) == 8


def test_the_module_is_pure():
    with open(os.path.join(HERE, "scope_verdict.py"), encoding="utf-8") as handle:
        source = handle.read()
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported == {"__future__", "hashlib", "json", "os", "sys", "typing", "component_ownership"}
    used_of_os = {n.attr for n in ast.walk(tree)
                  if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "os"}
    assert used_of_os == {"path"}  # only to find the S1 module in a source checkout
