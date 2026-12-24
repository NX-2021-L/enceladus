"""ENC-TSK-U03: pr_merge of a pull request that changes a workflow file, on io's stated word.

Same fakes as test_desk_writes_io_word_t66_0n.py. The rule under test: the merge call (and only it) is minted with workflows
write added when the pull request changes a file under .github/workflows AND the caller sends io_word true with head_sha;
without io_word the answer stays WORKFLOW_CHANGE_NEEDS_HUMAN; no other verb and no read ever mints with workflows.
"""
import dataclasses
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))

import desk_writes as dw  # noqa: E402
from test_desk_writes_io_word_t66_0n import Log, put_calls, run_merge, word_env  # noqa: E402
from test_desk_writes_t66_0b import PROJECT, SHA, TASK, Env, body, merge_env, task  # noqa: E402

WORKFLOW_PR_FILES = [{"filename": "backend/x.py"}, {"filename": ".github/workflows/ci.yml"}, {"filename": ".github/workflows/deploy.yml"}]


def with_workflows(**over):
    return word_env(pr_files=WORKFLOW_PR_FILES, **over)


def test_workflow_pr_with_io_word_merges_with_the_wider_mint_on_the_merge_call_only():
    env = with_workflows()
    (st, out), log = run_merge(env)
    assert st == 200 and out["merged"] is True and out["on_io_word"] is True
    assert out["workflow_files"] == [".github/workflows/ci.yml", ".github/workflows/deploy.yml"]
    puts = put_calls(env)
    assert len(puts) == 1 and puts[0][2] == dw.MERGE_WORKFLOW_PERMISSIONS
    assert puts[0][3] == {"merge_method": "merge", "sha": SHA}
    # every other call keeps a token without workflows, the file read included
    for method, path, perms, _b in env.calls:
        if (method, path) != (puts[0][0], puts[0][1]):
            assert "workflows" not in perms, (method, path, perms)
    assert [c for c in env.calls if "/files" in c[1]] and all(c[2] == dw.READ_PERMISSIONS for c in env.calls if "/files" in c[1])


def test_workflow_pr_without_io_word_is_refused_before_any_merge_with_the_next_step():
    env = merge_env(pr_files=WORKFLOW_PR_FILES)
    st, out = dw.run("pr_merge", env.deps(), PROJECT, TASK, body())
    assert st == 409 and out["code"] == "WORKFLOW_CHANGE_NEEDS_HUMAN"
    assert "state io's word (io_word true with head_sha)" in out["message"]
    assert out["workflow_files"] == [".github/workflows/ci.yml", ".github/workflows/deploy.yml"]
    assert not put_calls(env)
    for _m, _p, perms, _b in env.calls:
        assert "workflows" not in perms


def test_a_lease_with_merge_when_green_does_not_merge_a_workflow_change_either():
    env = merge_env(pr_files=WORKFLOW_PR_FILES)  # a lease that allows the merge on green
    st, out = dw.run("pr_merge", env.deps(), PROJECT, TASK, body())
    assert st == 409 and out["code"] == "WORKFLOW_CHANGE_NEEDS_HUMAN" and not put_calls(env)


def test_a_pr_without_workflow_files_never_asks_for_the_wider_mint():
    for env in (merge_env(pr_files=[{"filename": "backend/x.py"}, {"filename": "docs/.github/workflows.md"}]),
                word_env(pr_files=[{"filename": "backend/x.py"}])):
        if env.lease_body.get("allowed") is False:
            (st, out), _ = run_merge(env)
        else:
            st, out = dw.run("pr_merge", env.deps(), PROJECT, TASK, body())
        assert st == 200
        assert "workflow_files" not in out
        for _m, _p, perms, _b in env.calls:
            assert "workflows" not in perms and set(perms) <= {"pull_requests", "contents", "actions"}
        assert put_calls(env)[0][2] == dw.WRITE_PERMISSIONS


def test_a_renamed_workflow_file_counts_through_its_previous_name():
    env = word_env(pr_files=[{"filename": "ci/pipeline.yml", "previous_filename": ".github/workflows/ci.yml"}])
    (st, out), _ = run_merge(env)
    assert st == 200 and out["workflow_files"] == [".github/workflows/ci.yml"]
    assert put_calls(env)[0][2] == dw.MERGE_WORKFLOW_PERMISSIONS


def test_the_audit_line_says_in_words_that_a_workflow_change_was_merged_on_io_word_with_the_files():
    env = with_workflows()
    (st, out), log = run_merge(env)
    assert st == 200 and len(log.lines) == 1
    line = log.lines[0][2]
    assert "[IO-WORD-MERGE]" in line
    assert "A workflow-file change was merged on io's stated word, not verified by the desk" in line
    assert ".github/workflows/ci.yml" in line and ".github/workflows/deploy.yml" in line and "2 file(s)" in line
    assert "workflows write added to the merge call only" in line
    # a merge without workflow files has the old line, with no such sentence
    env2 = word_env()
    (_s, _o), log2 = run_merge(env2)
    assert "workflow-file change" not in log2.lines[0][2]


def test_the_audit_line_is_written_before_the_merge_and_a_failed_write_merges_nothing():
    env = with_workflows()
    (st, out), _ = run_merge(env, log=Log(status=500))
    assert st == 503 and out["code"] == "AUDIT_WRITE_FAILED" and not put_calls(env)


def test_the_other_checks_stay_in_force_on_a_workflow_merge():
    # head moved, checks not green, the head_sha rules
    env = with_workflows()
    (st, out), _ = run_merge(env, head_sha="f" * 40)
    assert st == 409 and out["code"] == "HEAD_MOVED" and not put_calls(env)
    env = with_workflows(runs=[Env.run(1, "CI", "pull_request", "completed", "failure")])
    (st, out), log = run_merge(env)
    assert st == 409 and out["code"] == "CHECKS_NOT_GREEN" and not put_calls(env) and not log.lines
    env = with_workflows()
    st, out = dw.run("pr_merge", dataclasses.replace(env.deps(), log=Log()), PROJECT, TASK, body(io_word=True))
    assert st == 400 and out["code"] == "INVALID_INPUT" and not put_calls(env)


def test_when_the_files_cannot_be_read_nothing_is_merged():
    env = word_env()
    original = env.gh

    def broken(method, path, perms, b):
        if "/files" in path:
            env.calls.append((method, path, dict(perms), b))
            return 502, {"message": "bad gateway"}
        return original(method, path, perms, b)

    env.gh = broken
    (st, out), log = run_merge(env)
    assert st == 502 and out["code"] == "UPSTREAM_GITHUB" and not put_calls(env) and not log.lines


def test_github_still_refusing_the_wider_token_is_named_for_a_human():
    env = with_workflows(merge_status=403, merge_data={"message": "Resource not accessible by integration"})
    (st, out), _ = run_merge(env)
    assert st == 409 and out["code"] == "WORKFLOW_CHANGE_NEEDS_HUMAN"


def test_no_other_verb_mints_with_workflows():
    msg = {"message": "Resource not accessible by integration"}
    env = Env(task=task(status="pr"), update_status=403, update_data=msg, pr_files=WORKFLOW_PR_FILES)
    st, out = dw.run("pr_update_branch", env.deps(), PROJECT, TASK, body())
    assert st == 409 and out["code"] == "WORKFLOW_CHANGE_NEEDS_HUMAN"
    for _m, _p, perms, _b in env.calls:
        assert "workflows" not in perms
    # the constants: the two-scope write token is unchanged; the wider one differs by exactly workflows
    assert dict(dw.WRITE_PERMISSIONS) == {"pull_requests": "write", "contents": "write"}
    assert dict(dw.MERGE_WORKFLOW_PERMISSIONS) == dict(dw.WRITE_PERMISSIONS, workflows="write")
    assert "workflows" not in dw.READ_PERMISSIONS
    # and the source mentions MERGE_WORKFLOW_PERMISSIONS only where the merge call is made
    src = open(os.path.join(HERE, "desk_writes.py")).read()
    uses = [ln for ln in src.splitlines() if "MERGE_WORKFLOW_PERMISSIONS" in ln and "=" in ln and not ln.lstrip().startswith(("#", "MERGE_WORKFLOW_PERMISSIONS:", '"""', "("))]
    assert len(uses) == 1 and "merge_perms = MERGE_WORKFLOW_PERMISSIONS" in uses[0]
