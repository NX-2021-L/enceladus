"""ENC-TSK-U07-0S (ENC-ISS-A16): github.pr.open and github.pr.update into the production branch on io's stated word.

Same fakes as test_desk_writes_t66_0b.py: no network, no AWS, every value synthetic. What is held here: the word opens and
updates the calling task's own pull request and nothing else; every refusal of before is still a refusal; the audit line comes
before the write and its failure stops the write; no token ever holds workflows; the other verbs gain nothing.
"""
import dataclasses
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))

import desk_commit  # noqa: E402
import desk_writes as dw  # noqa: E402
from test_desk_writes_io_word_t66_0n import Log  # noqa: E402
from test_desk_writes_pr_text_t66_0q import HISTORY, OLD, OTHER, PEnv  # noqa: E402
from test_desk_writes_release_pr_t66_a13 import BRANCH as RELEASE_BRANCH, NOTES, kit_env, release_pr  # noqa: E402
from test_desk_writes_t66_0b import CCI, HEAD2, NO_LEASE, PROJECT, REPO, SHA, TASK, body, task  # noqa: E402

OWN = "agent/" + TASK.lower() + "-kit"
WORD = {"io_word": True, "head_sha": SHA}
NO_LEASE_BODY = {"allowed": False, "reason": "no_lease", "lease": None}


def prod_pr(**over):
    pr = {
        "number": 7, "html_url": "https://github.example/pr/7", "state": "open", "draft": False, "merged": False, "title": "t",
        "body": f"## {TASK}\n\nCommit-complete: {CCI}\n", "head": {"ref": OWN, "sha": SHA, "repo": {"full_name": REPO}},
        "base": {"ref": "main", "repo": {"full_name": REPO, "default_branch": "main"}},
    }
    pr.update(over)
    return pr


def env_for(status="committed", **over):
    """A production task on enceladus, no lease at all, its branch pushed."""
    t = task(status=status, deploy_target="prod", history=list(HISTORY))
    t.update(over.pop("task_over", {}))
    over.setdefault("branches", [{"name": OWN}])
    over.setdefault("pr", prod_pr())
    return PEnv(task=t, lease_body=NO_LEASE_BODY, **over)


def run(verb, env, log=None, **over):
    log = Log() if log is None else log
    real = env.gh

    def gh(method, path, perms, b):  # the audit line's place in the order of calls
        if method != "GET":
            env.calls.append(("LOGGED", len(log.lines), {}, None))
        return real(method, path, perms, b)

    deps = dataclasses.replace(env.deps(), gh=gh, log=log)
    return dw.run(verb, deps, PROJECT, TASK, body(**over)), log


def writes(env):
    return [c for c in env.calls if c[0] in ("POST", "PUT", "PATCH", "DELETE")]


def refused(verb, env, status, code, log=None, **over):
    (st, out), log = run(verb, env, log, **over)
    assert (st, out.get("code")) == (status, code), out
    assert not writes(env) and not env.advances
    return out, log


# ------------------------------------------------------------------- what the word gives


def test_open_into_production_on_io_word_opens_labels_advances_and_logs_first():
    env = env_for()
    (st, out), log = run("pr_open", env, **WORD)
    assert st == 200 and out["created"] is True and out["on_io_word"] is True and out["pr"]["base"] == "main"
    create = writes(env)[0]
    assert create[0] == "POST" and create[1].endswith("/pulls") and create[3]["head"] == OWN and create[3]["base"] == "main"
    assert CCI in create[3]["body"] and "Deploy target: prod" in create[3]["body"]
    assert [c[1] for c in env.calls if c[0] == "LOGGED"][0] == 1  # the line was there before the first write
    assert len(log.lines) == 1 and env.advances[0]["target_status"] == "pr"
    project, tid, line, provider, _ = log.lines[0]
    assert (project, tid) == (PROJECT, TASK) and "[IO-WORD-OPEN]" in line and provider in line
    assert SHA in line and OWN in line and "base main" in line and "not verified by the desk" in line
    assert env.task["title"] not in line and CCI not in line


def test_no_token_of_an_open_or_update_into_production_holds_workflows_even_for_a_workflow_change():
    for verb in ("pr_open", "pr_update"):
        env = env_for(pr_files=[{"filename": ".github/workflows/_build.yml"}])
        (st, out), _ = run(verb, env, description="text", **WORD)
        assert st == 200, out
        perms = [c[2] for c in env.calls if c[0] != "LOGGED"]
        assert perms and all("workflows" not in p for p in perms)
        assert all(p in (dict(dw.READ_PERMISSIONS), dict(dw.WRITE_PERMISSIONS)) for p in perms)


def test_open_and_update_never_merge_or_dispatch():
    for verb in ("pr_open", "pr_update"):
        env = env_for()
        run(verb, env, description="text", **WORD)
        assert not [c for c in env.calls if c[0] == "PUT" or "dispatches" in str(c[1]) or "/merge" in str(c[1])]


def test_update_into_production_on_io_word_sets_the_text_and_logs_first():
    env = env_for(status="pr")
    (st, out), log = run("pr_update", env, description="A clearer text.", **WORD)
    assert st == 200 and out["updated"] is True and out["on_io_word"] is True
    assert "A clearer text." in env.patches[0]["body"] and CCI in env.patches[0]["body"]
    assert [c[1] for c in env.calls if c[0] == "LOGGED"] == [1]
    assert "[IO-WORD-UPDATE]" in log.lines[0][2] and f"{REPO}#7" in log.lines[0][2] and "A clearer text." not in log.lines[0][2]


def test_update_and_open_renew_an_older_cci_of_this_task_on_io_word():
    old = prod_pr(body=f"## {TASK}\n\nCommit-complete: {OLD}\n")
    env = env_for(status="pr", pr=old)
    (st, out), log = run("pr_update", env, **WORD)
    assert st == 200 and out["cci_refreshed"] is True and CCI in env.patches[0]["body"] and OLD not in env.patches[0]["body"]
    env = env_for(open_prs=[old], pr=old)
    (st, out), log = run("pr_open", env, **WORD)
    assert st == 200 and out["refreshed"] is True and out["created"] is False and len(log.lines) == 1


def test_a_call_that_changes_nothing_on_github_writes_no_line():
    env = env_for(open_prs=[prod_pr()])  # the retry after a failed advance
    (st, out), log = run("pr_open", env, **WORD)
    assert st == 200 and out["resumed"] is True and not writes(env) and not log.lines and env.advances


# ------------------------------------------------------------------- what stays refused


@pytest.mark.parametrize("verb", ["pr_open", "pr_update"])
@pytest.mark.parametrize("over", [{}, {"io_word": False}])
def test_without_the_word_the_refusal_is_as_before_with_the_hint(verb, over):
    out, log = refused(verb, env_for(), 403, "PRODUCTION_IS_IOS", description="x", **over)
    assert out["message"] == dw.PRODUCTION_RULE + dw.TEXT_WORD_HINT and out["base"] == "main" and not log.lines
    assert "io_word true" in out["message"] and "head_sha" in out["message"] and "never io's word" in out["message"]


@pytest.mark.parametrize("verb", ["pr_open", "pr_update"])
@pytest.mark.parametrize("over", [
    {"io_word": True}, {"head_sha": SHA}, {"io_word": False, "head_sha": SHA}, {"io_word": "true", "head_sha": SHA},
    {"io_word": 1, "head_sha": SHA}, {"io_word": True, "head_sha": "abc"}, {"io_word": True, "head_sha": 12},
])
def test_a_half_formed_word_is_a_400_and_nothing_is_read(verb, over):
    env = env_for()
    refused(verb, env, 400, "INVALID_INPUT", **over)
    assert env.calls == []


@pytest.mark.parametrize("verb", ["pr_open", "pr_update"])
def test_another_head_is_refused(verb):
    # the caller read another head than the task's validated commit
    _, log = refused(verb, env_for(), 409, "HEAD_MOVED", description="x", io_word=True, head_sha=HEAD2)
    assert not log.lines


def test_a_pull_request_whose_live_head_moved_is_refused():
    moved = prod_pr(head={"ref": OWN, "sha": HEAD2, "repo": {"full_name": REPO}})
    refused("pr_update", env_for(pr=moved), 409, "HEAD_MOVED", description="x", **WORD)
    refused("pr_open", env_for(open_prs=[moved]), 409, "HEAD_MOVED", description="x", **WORD)
    # and with the live head stated, the task's validated commit is another one
    refused("pr_update", env_for(pr=moved), 409, "HEAD_MOVED", description="x", io_word=True, head_sha=HEAD2)


@pytest.mark.parametrize("branch", [
    "agent/enc-tsk-other-kit", "agent/x", "v4/main", "auto/promote-v4main-to-main-1", "surgical/enc-tsk-t66-0b", TASK.lower(),
    "agent/" + TASK.lower() + "x", "x/agent/" + TASK.lower(),
])
def test_a_branch_that_is_not_the_tasks_own_is_refused(branch):
    refused("pr_open", env_for(branches=[{"name": branch}]), 403, "PR_NOT_THIS_TASKS", **WORD)
    pr = prod_pr(head={"ref": branch, "sha": SHA, "repo": {"full_name": REPO}})
    refused("pr_update", env_for(pr=pr), 403, "PR_NOT_THIS_TASKS", description="x", **WORD)


def test_a_childs_branch_is_not_the_parents_and_the_rule_is_the_commit_actions_own():
    child = TASK + "-0C"
    branch = "agent/" + child.lower() + "-fix"
    refused("pr_open", env_for(branches=[{"name": branch}], task_over={"subtask_ids": [child]}), 403, "PR_NOT_THIS_TASKS", **WORD)
    assert desk_commit._name_is_this_tasks is dw.is_own_branch


def test_a_fork_with_the_same_branch_name_is_refused():
    for repo in ({"full_name": "someone/enceladus"}, None):
        pr = prod_pr(head={"ref": OWN, "sha": SHA, "repo": repo})
        refused("pr_update", env_for(pr=pr), 403, "PR_NOT_THIS_TASKS", description="x", **WORD)


def test_another_tasks_pull_request_is_refused_on_io_word_too():
    for text in ("no commit id", f"Commit-complete: {OTHER}"):
        refused("pr_update", env_for(pr=prod_pr(body=text)), 403, "PR_NOT_THIS_TASKS", description="x", **WORD)
        refused("pr_open", env_for(open_prs=[prod_pr(body=text)]), 409, "PR_EXISTS", description="x", **WORD)


@pytest.mark.parametrize("target", ["gamma", "undeclared", ""])
def test_update_of_a_production_pull_request_needs_deploy_target_prod(target):
    refused("pr_update", env_for(task_over={"deploy_target": target}), 403, "PRODUCTION_IS_IOS", description="x", **WORD)


@pytest.mark.parametrize("over,code", [
    ({"status": "in-progress"}, "NOT_COMMITTED"), ({"commit_complete_id": ""}, "NOT_COMMITTED"), ({"commit_sha": ""}, "NOT_COMMITTED"),
    ({"active_agent_session_id": "ENC-SES-OTH"}, "CHECKOUT_REQUIRED"), ({"github_repo": "NX-2021-L/ro"}, "REPO_NOT_WRITABLE"),
])
def test_the_word_lifts_no_other_check_of_open(over, code):
    refused("pr_open", env_for(task_over=over), 409 if code == "NOT_COMMITTED" else 403, code, **WORD)


@pytest.mark.parametrize("verb", ["pr_open", "pr_update"])
def test_the_word_lifts_neither_the_claim_nor_the_scope_latch(verb):
    env = env_for(claim_error=dw.DeskWriteError(403, "SCI_REQUIRED", "no"))
    refused(verb, env, 403, "SCI_REQUIRED", **WORD)
    env = env_for()
    deps = dataclasses.replace(
        env.deps(), log=Log(), scope_latch=lambda *a: {"status": 409, "code": "SCOPE_LATCHED", "message": "m", "details": {}})
    st, out = dw.run(verb, deps, PROJECT, TASK, body(**WORD))
    assert out["code"] == "SCOPE_LATCHED" and not env.calls


@pytest.mark.parametrize("verb", ["pr_open", "pr_update"])
@pytest.mark.parametrize("log", [Log(status=500), Log(status=409), Log(exc=TimeoutError("slow"))])
def test_if_the_audit_line_cannot_be_written_nothing_is_sent(verb, log):
    refused(verb, env_for(), 503, "AUDIT_WRITE_FAILED", log=log, description="x", **WORD)


@pytest.mark.parametrize("verb", ["pr_open", "pr_update"])
def test_with_no_log_at_all_nothing_is_sent(verb):
    env = env_for()
    st, out = dw.run(verb, env.deps(), PROJECT, TASK, body(description="x", **WORD))
    assert st == 503 and out["code"] == "AUDIT_WRITE_FAILED" and not writes(env)


@pytest.mark.parametrize("verb,state", [("pr_update_branch", "open"), ("pr_close", "open"), ("pr_reopen", "closed")])
@pytest.mark.parametrize("word", [{}, WORD])
def test_the_other_verbs_never_reach_a_production_pull_request(verb, state, word):
    env = env_for(status="pr", pr=prod_pr(state=state))
    env.lease_body = {"allowed": True, "reason": "ok", "lease": {"merge_when_green": True}}  # even with the lease
    out, _ = refused(verb, env, 403, "PRODUCTION_IS_IOS", **word)
    assert out["message"] == dw.PRODUCTION_RULE  # no hint: there is no such way
    refused(verb, env_for(status="pr", pr=prod_pr(state=state)), 403, "WRITE_VERB_NOT_ALLOWED", **word)


def test_opening_gives_no_merge():
    env = env_for(status="pr")
    (st, out), _ = run("pr_merge", env)
    assert out["code"] in ("PRODUCTION_IS_IOS", "WRITE_VERB_NOT_ALLOWED") and not writes(env)


# ------------------------------------------------------------------- the working branch


def test_a_gamma_open_never_resumes_or_rewrites_a_production_pull_request_on_the_same_branch():
    env = env_for(open_prs=[prod_pr(body=f"Commit-complete: {OLD}")], task_over={"deploy_target": "gamma"})
    (st, out), log = run("pr_open", env, description="x")
    assert st == 200 and out["created"] is True and out["pr"]["base"] == "v4/main" and not env.patches and not log.lines


def test_a_production_open_does_not_resume_the_gamma_pull_request_of_the_same_branch():
    env = env_for(open_prs=[prod_pr(base={"ref": "v4/main"})])
    (st, out), _ = run("pr_open", env, **WORD)
    assert st == 200 and out["created"] is True and out["pr"]["base"] == "main"


def test_into_the_working_branch_the_word_changes_nothing_but_the_head_must_match():
    env = env_for(task_over={"deploy_target": "gamma"}, branches=[{"name": "agent/x"}])
    (st, out), log = run("pr_open", env, **WORD)
    assert st == 200 and "on_io_word" not in out and not log.lines
    env = env_for(task_over={"deploy_target": "gamma"})
    refused("pr_open", env, 409, "HEAD_MOVED", io_word=True, head_sha=HEAD2)
    gamma_pr = prod_pr(base={"ref": "v4/main", "repo": {"full_name": REPO, "default_branch": "main"}})
    refused("pr_update", env_for(pr=gamma_pr), 409, "HEAD_MOVED", description="x", io_word=True, head_sha=HEAD2)
    (st, out), log = run("pr_update", env_for(pr=gamma_pr), description="x", **WORD)
    assert st == 200 and "on_io_word" not in out and not log.lines


# ------------------------------------------------------------------- together with the release bot's takeover (ENC-ISS-A13)


def release_into_production():
    """The release bot's pull request, exactly as open takes it over elsewhere, but into the production branch of this repo."""
    pr = release_pr(
        head={"ref": RELEASE_BRANCH, "sha": SHA, "repo": {"full_name": REPO}},
        base={"ref": "main", "repo": {"full_name": REPO, "default_branch": "main"}},
    )
    assert dw._is_unclaimed_release_pr(pr, "main", REPO)  # so only the production rules can refuse it
    return env_for(branches=[{"name": RELEASE_BRANCH}], open_prs=[pr], pr=pr)


def test_a_release_bots_pull_request_into_production_is_never_taken_over():
    _, log = refused("pr_open", release_into_production(), 403, "PR_NOT_THIS_TASKS", **WORD)
    assert not log.lines
    refused("pr_open", release_into_production(), 403, "PRODUCTION_IS_IOS")


def test_the_audit_line_would_come_before_a_takeovers_write_too(monkeypatch):
    # No such call exists: the own-branch rule refuses it (above). With that rule taken out, the line still guards the write.
    monkeypatch.setattr(dw, "is_own_branch", lambda *a: True)
    env = release_into_production()
    (st, out), log = run("pr_open", env, **WORD)
    assert st == 200 and out["adopted"] is True and out["on_io_word"] is True and len(log.lines) == 1
    assert [c[1] for c in env.calls if c[0] == "LOGGED"] == [1] and len(env.patches) == 1
    refused("pr_open", release_into_production(), 503, "AUDIT_WRITE_FAILED", log=Log(status=500), **WORD)


@pytest.mark.parametrize("word", [{}, WORD])
@pytest.mark.parametrize("repo", ["NX-2021-L/finance", "NX-2021-L/plain", "NX-2021-L/samebranch"])
def test_on_a_repo_with_one_trunk_the_takeover_works_and_the_branch_rule_does_not_reach_it(repo, word):
    """plain is the shape of a kit repo: merge mark io_word, no default_ref, base main. A merge there is a merge into production
    (is_production_base with merging=True); an open or an update is not, and the takeover rests on that."""
    pr = release_pr(head={"ref": RELEASE_BRANCH, "sha": SHA, "repo": {"full_name": repo}},
                    base={"ref": "main", "repo": {"full_name": repo, "default_branch": "main"}})
    env, log = kit_env(pr), Log()
    env.task["github_repo"] = repo
    assert not dw.is_own_branch(RELEASE_BRANCH, TASK, env.task)
    deps = dataclasses.replace(env.deps(lease_repos=NO_LEASE), log=log)
    st, out = dw.run("pr_open", deps, PROJECT, TASK, body(pr_number=None, **word))
    assert st == 200 and out["adopted"] is True and out["pr"]["base"] == "main" and "on_io_word" not in out, out
    assert CCI in env.patches[0]["body"] and NOTES in env.patches[0]["body"] and not log.lines
    assert [a["target_status"] for a in env.advances] == ["pr"]
    # and once it carries the CCI, the task can update its text there without the word
    env.pr = dict(pr, body=env.patches[0]["body"])
    st, out = dw.run("pr_update", deps, PROJECT, TASK, body(pr_number=391, description="Release notes.", **word))
    assert st == 200 and out["updated"] is True and "on_io_word" not in out and not log.lines, out


def test_the_hint_sends_what_the_surgical_path_can_carry_there():
    assert "surgical path can carry goes that way" in dw.TEXT_WORD_HINT and "workflow file" in dw.TEXT_WORD_HINT
