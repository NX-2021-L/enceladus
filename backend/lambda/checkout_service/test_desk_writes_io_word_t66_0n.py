"""ENC-TSK-T66-0N: github.pr.merge on io's word (io_word true + head_sha).

Same fakes as test_desk_writes_t66_0b.py; nothing touches the network or AWS, every value is synthetic.
Each gate the io_word merge drops is tested with and without io_word; each gate it keeps is tested with io_word;
a missing or wrong head_sha; the audit line and its failure; and the old calls, unchanged.
"""
import dataclasses
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))

import desk_writes as dw  # noqa: E402
from test_desk_writes_t66_0b import (  # noqa: E402
    CCI, NO_LEASE, PROJECT, REPO, SES, SHA, TASK, Env, body, merge_env, task,
)

HEAD_OTHER = "f" * 40


class Log:
    """A fake of the route's worklog append. ``lines`` records every call."""

    def __init__(self, status=200, exc=None):
        self.status = status
        self.exc = exc
        self.lines = []

    def __call__(self, project_id, task_id, description, provider, governance_hash):
        self.lines.append((project_id, task_id, description, provider, governance_hash))
        if self.exc:
            raise self.exc
        return self.status, {}


def run_merge(env, log=None, lease_repos=None, **over):
    """Run pr_merge on io's word by default. ``log`` None means a Log that works."""
    log = Log() if log is None else log
    deps = dataclasses.replace(env.deps(**({"lease_repos": lease_repos} if lease_repos is not None else {})), log=log)
    b = body(**over)
    if "no_word" not in over:
        b.setdefault("io_word", True)
        b.setdefault("head_sha", SHA)
    b.pop("no_word", None)
    b = {k: v for k, v in b.items() if v is not dw}  # a value of the module itself means: leave the key out
    return dw.run("pr_merge", deps, PROJECT, TASK, b), log


def word_env(**over):
    """A task on enceladus with no lease at all and a pull request into the working branch."""
    return Env(task=task(status="pr"), lease_body={"allowed": False, "reason": "no_lease", "lease": None}, **over)


def put_calls(env):
    return [c for c in env.calls if c[0] == "PUT"]


# ---------------------------------------------------------------------------- the dropped gates, with and without io_word


def test_no_lease_refuses_without_io_word_and_merges_with_it():
    env = word_env()
    st, out = dw.run("pr_merge", env.deps(), PROJECT, TASK, body())
    assert st == 403 and out["code"] == "WRITE_VERB_NOT_ALLOWED" and not put_calls(env)
    env = word_env()
    (st, out), log = run_merge(env)
    assert st == 200 and out["merged"] is True and out["on_io_word"] is True and out["branch_kept"] is True
    put = put_calls(env)[0]
    assert put[1].endswith("/pulls/7/merge") and put[3] == {"merge_method": "merge", "sha": SHA}
    assert len(log.lines) == 1


def test_a_lease_without_merge_when_green_is_not_needed_with_io_word():
    lease = {"allowed": True, "reason": "ok", "lease": {"repo": REPO, "session_id": SES, "merge_when_green": False}}
    env = merge_env(lease_body=lease)
    st, out = dw.run("pr_merge", env.deps(lease_repos=NO_LEASE), PROJECT, TASK, body())
    assert st == 403 and out["code"] == "MERGE_NEEDS_IO_WORD"
    (st, out), _ = run_merge(merge_env(lease_body=lease), lease_repos=NO_LEASE)
    assert st == 200 and out["on_io_word"] is True


def test_the_lease_route_is_not_even_read_on_io_word():
    env = word_env(lease_exc=RuntimeError("the lease route is down"))
    st, out = dw.run("pr_merge", env.deps(), PROJECT, TASK, body())
    assert st == 503 and out["code"] == "LEASE_CHECK_FAILED"
    (st, out), _ = run_merge(word_env(lease_exc=RuntimeError("the lease route is down")))
    assert st == 200


def test_an_io_word_mark_on_a_plain_repo_refuses_without_io_word_and_merges_with_it():
    def plain():
        e = Env(task=task(status="pr", github_repo="NX-2021-L/plain"), lease_body={}, default_branch="main")
        e.pr = dict(e.pr, base={"ref": "main", "repo": {"full_name": "NX-2021-L/plain", "default_branch": "main"}})
        return e

    env = plain()
    st, out = dw.run("pr_merge", env.deps(lease_repos=NO_LEASE), PROJECT, TASK, body())
    assert st == 403 and out["code"] == "PRODUCTION_IS_IOS" and not put_calls(env)
    env = plain()
    (st, out), log = run_merge(env, lease_repos=NO_LEASE)
    assert st == 200 and out["on_io_word"] is True and put_calls(env)
    assert "plain" in log.lines[0][2]


def test_production_base_refuses_without_io_word_and_merges_with_it():
    env = merge_env()
    env.pr = dict(env.pr, base={"ref": "main", "repo": {"full_name": REPO, "default_branch": "main"}})
    st, out = dw.run("pr_merge", env.deps(), PROJECT, TASK, body())
    assert st == 403 and out["code"] == "PRODUCTION_IS_IOS" and not put_calls(env)
    env = word_env()
    env.pr = dict(env.pr, base={"ref": "main", "repo": {"full_name": REPO, "default_branch": "main"}})
    (st, out), log = run_merge(env)
    assert st == 200 and put_calls(env)
    assert "base main" in log.lines[0][2]


def test_a_pull_request_that_is_not_the_tasks_own_refuses_without_io_word_and_merges_with_it():
    def other():
        e = word_env()
        e.pr = dict(e.pr, body="a release pull request with no commit-complete id at all")
        return e

    env = merge_env()
    env.pr = dict(env.pr, body="a different task's body " + "CCI-" + "0" * 32)
    st, out = dw.run("pr_merge", env.deps(), PROJECT, TASK, body())
    assert st == 403 and out["code"] == "PR_NOT_THIS_TASKS"
    env = other()
    (st, out), _ = run_merge(env)
    assert st == 200 and put_calls(env)


def test_the_anchor_task_needs_no_commit_complete_id_on_io_word():
    env = word_env()
    env.task = task(status="in-progress", commit_complete_id="", commit_sha="")
    st, out = dw.run("pr_merge", env.deps(), PROJECT, TASK, body())
    assert st == 403  # the lease gate answers first, the old way
    (st, out), _ = run_merge(env)
    assert st == 200


# ---------------------------------------------------------------------------- the kept gates, with io_word


def test_io_word_still_needs_a_server_minted_session_and_a_valid_claim():
    env = word_env()
    (st, out), log = run_merge(env, provider="not-a-session")
    assert st == 403 and out["code"] == "CALLER_NOT_A_SESSION" and not put_calls(env) and not log.lines
    env = word_env(claim_error=dw.DeskWriteError(403, "SCI_REQUIRED", "bad claim"))
    (st, out), log = run_merge(env)
    assert st == 403 and out["code"] == "SCI_REQUIRED" and not put_calls(env) and not log.lines


def test_io_word_still_needs_the_active_checkout_on_the_task():
    env = word_env()
    env.task = task(status="pr", active_agent_session_id="ENC-SES-OTH")
    (st, out), log = run_merge(env)
    assert st == 403 and out["code"] == "CHECKOUT_REQUIRED" and not put_calls(env) and not log.lines
    env.task = task(status="pr", active_agent_session=False)
    (st, out), log = run_merge(env)
    assert st == 403 and out["code"] == "CHECKOUT_REQUIRED"


def test_io_word_still_needs_a_registered_repo_with_the_write_flag():
    env = word_env()
    env.task = task(status="pr", github_repo="NX-2021-L/ro")
    (st, out), log = run_merge(env)
    assert st == 403 and out["code"] == "REPO_NOT_WRITABLE" and not put_calls(env) and not log.lines
    env.task = task(status="pr", github_repo="NX-2021-L/not-registered")
    (st, out), log = run_merge(env)
    assert st == 404 and out["code"] == "REPO_NOT_REGISTERED" and not put_calls(env) and not log.lines


def test_io_word_still_needs_the_pull_request_to_be_in_the_tasks_repo():
    env = word_env()
    env.pr = dict(env.pr, base={"ref": "v4/main", "repo": {"full_name": "NX-2021-L/elsewhere", "default_branch": "main"}})
    (st, out), log = run_merge(env)
    assert st == 403 and out["code"] == "PR_NOT_THIS_TASKS" and not put_calls(env) and not log.lines
    # and every GitHub read and write names the task's own repo
    env = word_env()
    run_merge(env)
    assert all(f"/repos/{REPO}" in c[1] for c in env.calls)


@pytest.mark.parametrize("pr_over", [{"state": "closed"}, {"merged": True}, {"draft": True}])
def test_io_word_still_needs_an_open_pull_request_that_is_not_a_draft(pr_over):
    env = word_env()
    env.pr = dict(env.pr, **pr_over)
    (st, out), log = run_merge(env)
    assert st == 409 and out["code"] == "NOT_MERGEABLE" and not put_calls(env) and not log.lines


def test_io_word_still_needs_every_workflows_newest_run_green():
    for runs in (
        [Env.run(1, "CI", "push", "completed", "failure")],
        [Env.run(1, "CI", "push", "in_progress", None)],
        [],
    ):
        env = word_env(runs=runs)
        (st, out), log = run_merge(env)
        assert st == 409 and out["code"] == "CHECKS_NOT_GREEN" and not put_calls(env), runs
        assert not log.lines  # a refused merge writes no audit line: nothing was attempted


def test_io_word_merge_is_a_merge_commit_with_the_branch_kept_and_no_workflows_scope():
    env = word_env()
    (st, out), _ = run_merge(env)
    assert st == 200 and out["branch_kept"] is True
    assert put_calls(env)[0][3]["merge_method"] == "merge"
    assert not [c for c in env.calls if c[0] == "DELETE"]
    for _method, _path, perms, _body in env.calls:
        assert "workflows" not in perms and set(perms) <= {"pull_requests", "contents", "actions"}


def test_io_word_merge_of_a_workflow_change_is_named_for_a_human():
    msg = "Resource not accessible by integration"
    env = word_env(merge_status=403, merge_data={"message": msg}, pr_files=[{"filename": ".github/workflows/ci.yml"}])
    (st, out), _ = run_merge(env)
    assert st == 409 and out["code"] == "WORKFLOW_CHANGE_NEEDS_HUMAN"


def test_io_word_still_fails_closed_when_the_desk_is_not_configured():
    env = word_env()
    deps = dataclasses.replace(env.deps(lease_repos=frozenset()), log=Log())
    st, out = dw.run("pr_merge", deps, PROJECT, TASK, body(io_word=True, head_sha=SHA))
    assert st == 503 and out["code"] == "DESK_NOT_CONFIGURED" and not env.calls
    deps = dataclasses.replace(env.deps(lease_api_base=""), log=Log())
    st, out = dw.run("pr_merge", deps, PROJECT, TASK, body(io_word=True, head_sha=SHA))
    assert st == 503 and out["code"] == "DESK_NOT_CONFIGURED" and not env.calls


# ---------------------------------------------------------------------------- the arguments


def test_io_word_without_head_sha_is_a_400_and_nothing_is_read_or_written():
    env = word_env()
    (st, out), log = run_merge(env, head_sha=dw)
    assert st == 400 and out["code"] == "INVALID_INPUT" and "head_sha" in out["message"]
    assert not env.calls and not log.lines


def test_head_sha_without_io_word_is_a_400_too():
    env = word_env()
    for extra in ({"io_word": dw}, {"io_word": False}):
        (st, out), log = run_merge(env, no_word=True, head_sha=SHA, **extra)
        assert st == 400 and out["code"] == "INVALID_INPUT", extra
        assert not env.calls and not log.lines


@pytest.mark.parametrize("bad_sha", ["", "abc", "g" * 40, "c" * 39, "c" * 41, 7, ["c" * 40]])
def test_a_malformed_head_sha_is_a_400(bad_sha):
    env = word_env()
    (st, out), log = run_merge(env, head_sha=bad_sha)
    assert st == 400 and out["code"] == "INVALID_INPUT" and not env.calls and not log.lines


@pytest.mark.parametrize("bad_word", ["true", "yes", 1, 0, [], {}])
def test_io_word_must_be_a_boolean(bad_word):
    env = word_env()
    (st, out), log = run_merge(env, io_word=bad_word)
    assert st == 400 and out["code"] == "INVALID_INPUT" and not env.calls and not log.lines


def test_an_upper_case_head_sha_is_read_as_the_same_commit():
    env = word_env()
    (st, out), _ = run_merge(env, head_sha=SHA.upper())
    assert st == 200


def test_a_wrong_head_sha_is_head_moved_and_nothing_is_merged_or_logged():
    env = word_env()
    (st, out), log = run_merge(env, head_sha=HEAD_OTHER)
    assert st == 409 and out["code"] == "HEAD_MOVED" and out["head_sha"] == SHA
    assert not put_calls(env) and not log.lines
    # the check is made before the runs are read: a moved head never reads another commit's runs
    assert not [c for c in env.calls if "/actions/runs" in c[1]]


def test_a_head_sha_that_matches_but_was_moved_after_the_check_is_still_refused_by_github():
    env = word_env(merge_status=409, merge_data={"message": "Head branch was modified. Review and try the merge again."})
    (st, out), _ = run_merge(env)
    assert st == 409 and out["code"] == "HEAD_MOVED"
    assert put_calls(env)[0][3]["sha"] == SHA  # GitHub is told the head the desk checked


# ---------------------------------------------------------------------------- the audit line


def test_the_audit_line_is_written_before_the_merge_and_names_what_was_asked():
    order = []

    class OrderedEnv(Env):
        def gh(self, method, path, perms, b):
            if method == "PUT" and path.endswith("/merge"):
                order.append("PUT")
            return super().gh(method, path, perms, b)

    class OrderedLog(Log):
        def __call__(self, *a):
            order.append("LOG")
            return super().__call__(*a)

    env = OrderedEnv(task=task(status="pr"), lease_body={"allowed": False, "reason": "no_lease", "lease": None})
    (st, out), log = run_merge(env, log=OrderedLog(), governance_hash="g" * 64)
    assert st == 200 and order == ["LOG", "PUT"]
    project_id, task_id, line, provider, ghash = log.lines[0]
    assert (project_id, task_id, provider, ghash) == (PROJECT, TASK, SES, "g" * 64)
    for needle in (SES, REPO, "#7", SHA, "base v4/main", "io_word true", "IO-WORD-MERGE"):
        assert needle in line, needle
    assert "20" in line  # a timestamp


def test_the_audit_line_never_holds_io_words_or_a_title_or_a_body():
    env = word_env()
    env.pr = dict(env.pr, title="a private title", body=f"a private body {CCI}")
    (st, out), log = run_merge(env, io_word_text="io said: merge it now please")
    text = log.lines[0][2] + json.dumps(out)
    assert "io said" not in text and "private title" not in text and "private body" not in text


@pytest.mark.parametrize("log", [Log(status=500), Log(status=403), Log(status=409), Log(exc=RuntimeError("tracker down"))])
def test_if_the_audit_line_cannot_be_written_nothing_is_merged(log):
    env = word_env()
    (st, out), _ = run_merge(env, log=log)
    assert st == 503 and out["code"] == "AUDIT_WRITE_FAILED" and not put_calls(env)
    assert "nothing was merged" in out["message"]
    assert "tracker down" not in json.dumps(out)


def test_without_a_log_dependency_an_io_word_merge_is_refused():
    env = word_env()
    st, out = dw.run("pr_merge", env.deps(), PROJECT, TASK, body(io_word=True, head_sha=SHA))
    assert st == 503 and out["code"] == "AUDIT_WRITE_FAILED" and not put_calls(env)


def test_an_unexpected_audit_failure_still_leaves_no_bare_500_and_no_merge():
    class Boom(Log):
        def __call__(self, *a):
            raise ValueError("boom")

    env = word_env()
    (st, out), _ = run_merge(env, log=Boom())
    assert st == 503 and not put_calls(env)


# ---------------------------------------------------------------------------- the old calls, unchanged


def test_an_old_merge_call_answers_exactly_as_before_and_never_writes_an_audit_line():
    env = merge_env()
    log = Log()
    deps = dataclasses.replace(env.deps(), log=log)
    st, out = dw.run("pr_merge", deps, PROJECT, TASK, body())
    assert st == 200 and "on_io_word" not in out and not log.lines
    assert set(out) == {"success", "verb", "repo", "pr_number", "merged", "merge_sha", "head_sha", "merged_at", "branch_kept"}
    # the same call without the new dependency at all
    st2, out2 = dw.run("pr_merge", merge_env().deps(), PROJECT, TASK, body())
    assert (st2, out2) == (st, out)


def test_io_word_false_alone_is_the_old_call():
    env = merge_env()
    log = Log()
    deps = dataclasses.replace(env.deps(), log=log)
    st, out = dw.run("pr_merge", deps, PROJECT, TASK, body(io_word=False))
    assert st == 200 and "on_io_word" not in out and not log.lines


def test_the_two_merge_refusals_gain_one_sentence_and_the_others_do_not():
    hint = dw.IO_WORD_HINT.strip()
    st, out = dw.run("pr_merge", merge_env(lease_body={"allowed": True, "lease": {"merge_when_green": False}}).deps(lease_repos=NO_LEASE), PROJECT, TASK, body())
    assert out["code"] == "MERGE_NEEDS_IO_WORD" and out["message"].endswith(hint)
    assert out["message"].startswith(dw.MERGE_WORD_RULE[: len(dw.MERGE_WORD_RULE) - len(dw.IO_WORD_HINT)])
    env = merge_env()
    env.pr = dict(env.pr, base={"ref": "main", "repo": {"full_name": REPO, "default_branch": "main"}})
    st, out = dw.run("pr_merge", env.deps(), PROJECT, TASK, body())
    assert out["code"] == "PRODUCTION_IS_IOS" and out["message"] == dw.PRODUCTION_RULE + dw.IO_WORD_HINT
    assert "io_word" in out["message"] and "head_sha" in out["message"] and "never io's word" in out["message"]
    # open has its own sentence (ENC-TSK-U07-0S), never the merge's; update_branch keeps the rule text exactly
    st, out = dw.run("pr_open", Env(task=task(deploy_target="prod")).deps(), PROJECT, TASK, body())
    assert out["code"] == "PRODUCTION_IS_IOS" and out["message"] == dw.PRODUCTION_RULE + dw.TEXT_WORD_HINT
    st, out = dw.run("pr_update_branch", Env(task=task(status="pr"), pr=env.pr).deps(), PROJECT, TASK, body())
    assert out["code"] == "PRODUCTION_IS_IOS" and out["message"] == dw.PRODUCTION_RULE
    # the lease refusal is not one of the two
    st, out = dw.run("pr_merge", word_env().deps(), PROJECT, TASK, body())
    assert out["code"] == "WRITE_VERB_NOT_ALLOWED" and dw.IO_WORD_HINT not in out["message"]


def test_io_word_changes_nothing_for_an_open_into_the_working_branch_or_for_update_branch():
    env = Env()
    st, out = dw.run("pr_open", env.deps(), PROJECT, TASK, body(io_word=True, head_sha=SHA))
    assert st == 200 and out["created"] is True
    env = word_env()
    st, out = dw.run("pr_update_branch", env.deps(), PROJECT, TASK, body(io_word=True, head_sha=SHA))
    assert st == 403 and out["code"] == "WRITE_VERB_NOT_ALLOWED"  # still the lease, which io_word never relaxes here


def test_the_lambda_wires_the_audit_line_to_its_own_worklog_append():
    import importlib.util

    spec = importlib.util.spec_from_file_location("checkout_lf_t66_0n_wiring", os.path.join(HERE, "lambda_function.py"))
    lf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lf)
    calls = []
    lf._log_task = lambda *a: calls.append(a) or (200, {"success": True})
    assert lf._desk_deps().log is lf._desk_log
    assert lf._desk_log("p", "t", "line", SES, "h") == (200, {"success": True})
    assert calls == [("p", "t", "line", SES, "h")]
    # a worklog append that answers with something that is not an object is still a (status, dict)
    lf._log_task = lambda *a: (500, "boom")
    assert lf._desk_log("p", "t", "line", SES, "h") == (500, {})
