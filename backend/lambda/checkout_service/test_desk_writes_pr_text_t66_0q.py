"""ENC-TSK-T66-0Q: github.pr.update, github.pr.close, github.pr.reopen, title and description on open, and the
refreshed CCI on open.

Same fakes as test_desk_writes_t66_0b.py (no network, no AWS, every value synthetic), with a PATCH on the pull request.
"""
import json
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))

import desk_writes as dw  # noqa: E402
from test_desk_writes_t66_0b import CCI, PROJECT, REPO, SES, SHA, TASK, Env, body, task  # noqa: E402

OLD = "CCI-" + "a" * 32
OTHER = "CCI-" + "9" * 32
HISTORY = [
    {"description": f"Field 'commit_complete_id' set to '{OLD}' [provider={SES}]", "status": "worklog", "timestamp": "2026-12-23T08:00:00Z"},
    {"description": f"Field 'commit_complete_id' set to '' [provider={SES}]", "status": "worklog", "timestamp": "2026-12-23T08:30:00Z"},
    {"description": f"Field 'commit_complete_id' set to '{CCI}' [provider={SES}]", "status": "worklog", "timestamp": "2026-12-23T09:00:00Z"},
]
TOKEN = "gh" + "s_" + "Ab1" * 12  # assembled at run time: no secret-shaped literal is committed


def token(cci_task=TASK, project=PROJECT, kind="CCI"):
    return {"token_type": kind, "task_id": cci_task, "project_id": project, "created_at": "2026-12-23T08:00:00Z"}


class PEnv(Env):
    """Env with PATCH on a pull request. ``patches`` records every PATCH body. ``tokens`` is the checkout service's own
    token table: which task each CCI was issued for."""

    def __init__(self, **over):
        self.patches = []
        self.patch_status = 200
        self.patch_data = None
        self.token_exc = None
        self.tokens = {OLD: token(), CCI: token(), OTHER: token("ENC-TSK-SOMEONE-ELSE")}
        super().__init__(**over)

    def lookup_cci(self, cci):
        if self.token_exc:
            raise self.token_exc
        return self.tokens.get(cci)

    def deps(self, *a, **k):
        import dataclasses
        return dataclasses.replace(super().deps(*a, **k), lookup_cci=self.lookup_cci)

    def gh(self, method, path, perms, b):
        if method == "PATCH" and re.search(r"/pulls/\d+$", path):
            self.calls.append((method, path, dict(perms), b))
            self.patches.append(b)
            if self.patch_status != 200:
                return self.patch_status, self.patch_data or {"message": "Validation Failed"}
            if self.patch_data is not None:
                return 200, self.patch_data
            new = dict(self.pr)
            new.update(b)
            return 200, new
        return super().gh(method, path, perms, b)


def penv(**over):
    over.setdefault("task", task(status="pr", history=list(HISTORY)))
    env = PEnv(**over)
    return env


def run(verb, env, **over):
    return dw.run(verb, env.deps(), PROJECT, TASK, body(**over))


def block_of(text):
    return text[text.index(dw.BLOCK_BEGIN): text.index(dw.BLOCK_END) + len(dw.BLOCK_END)]


def first_cci(text):
    return re.search(r"CCI-[0-9a-f]{32}", text).group(0)


# ---------------------------------------------------------------------------- update: the block and the agent's text


def test_update_writes_the_block_first_and_the_agents_text_below_it():
    env = penv()
    st, out = run("pr_update", env, title="A clearer title", description="Summary line.\n\nTest notes: ran the suite.")
    assert st == 200 and out["updated"] is True and out["title_set"] is True and out["description_set"] is True
    patch = env.patches[0]
    assert patch["title"] == "A clearer title"
    text = patch["body"]
    assert text.startswith(dw.BLOCK_BEGIN) and first_cci(text) == CCI  # the commit gate reads the first CCI
    assert f"Commit-complete: {CCI}" in text and TASK in text and "Deploy target: gamma" in text and SES in text
    assert text.split(dw.BLOCK_END, 1)[1].strip() == "Summary line.\n\nTest notes: ran the suite."
    assert env.advances == [] and not [c for c in env.calls if c[0] in ("PUT", "POST")]


def test_update_with_neither_field_refreshes_only_the_block_and_keeps_the_text_below():
    env = penv()
    stale = dw._pr_body(TASK, "t", OLD, "gamma", "ENC-SES-OLD", "Kept text below.")
    env.pr = dict(env.pr, body=stale)
    st, out = run("pr_update", env)
    assert st == 200 and out["updated"] is True and out["title_set"] is False and out["description_set"] is False
    assert out["cci_refreshed"] is True
    text = env.patches[0]["body"]
    assert first_cci(text) == CCI and OLD not in text and text.split(dw.BLOCK_END, 1)[1].strip() == "Kept text below."
    assert "title" not in env.patches[0]


def test_update_of_a_body_from_before_the_block_keeps_every_line_the_agent_wrote():
    env = penv()
    env.pr = dict(env.pr, body=(
        f"## {TASK}\n\nThe desk write routes\n\nCommit-complete: {OLD}\n\nDeploy target: gamma\n\n"
        "Opened through the Enceladus desk (github.pr.open) by session ENC-SES-OLD.\n\n"
        f"Summary the agent wrote.\n\nTest notes {OLD} were run.\n\n- bullet one\n- bullet two\n"
    ))
    st, out = run("pr_update", env)
    assert st == 200 and out["updated"] is True
    text = env.patches[0]["body"]
    assert text.startswith(dw.BLOCK_BEGIN) and first_cci(text) == CCI and OLD not in text and text.count(CCI) == 1
    tail = text.split(dw.BLOCK_END, 1)[1]
    assert "Summary the agent wrote." in tail and "- bullet one" in tail and "- bullet two" in tail
    assert "Opened through" not in tail and "Deploy target" not in tail.split("Summary")[0]
    assert "\n\n\n" not in tail


def test_update_of_a_body_with_no_block_and_a_description_replaces_the_whole_text():
    env = penv()
    env.pr = dict(env.pr, body=f"old text {OLD}")
    st, out = run("pr_update", env, description="Fresh.")
    assert st == 200 and "old text" not in env.patches[0]["body"] and env.patches[0]["body"].endswith("Fresh.\n")


def test_update_that_changes_nothing_sends_nothing():
    env = penv()
    env.pr = dict(env.pr, body=dw._pr_body(TASK, "The desk write routes", CCI, "gamma", SES, "Same text."), title="Same")
    st, out = run("pr_update", env, title="Same", description="Same text.")
    assert st == 200 and out["updated"] is False and not env.patches


def test_update_matches_the_pull_request_by_an_older_cci_of_this_task_but_not_another_tasks():
    env = penv()
    env.pr = dict(env.pr, body=f"Commit-complete: {OLD}\n")
    assert run("pr_update", env, description="x")[0] == 200
    env = penv()
    env.pr = dict(env.pr, body=f"Commit-complete: {OTHER}\n")
    st, out = run("pr_update", env, description="x")
    assert st == 403 and out["code"] == "PR_NOT_THIS_TASKS" and not env.patches


def test_update_needs_an_open_pull_request_and_the_tasks_current_cci_on_record():
    st, out = run("pr_update", penv(pr=dict(Env().pr, state="closed")), description="x")
    assert st == 409 and out["code"] == "NOT_OPEN"
    env = penv(task=task(status="deploy-success", commit_complete_id="", history=list(HISTORY)))
    st, out = run("pr_update", env, description="x")
    assert st == 409 and out["code"] == "NOT_COMMITTED" and not env.patches


# ---------------------------------------------------------------------------- the limits


def test_a_title_or_description_over_the_cap_is_refused_and_names_the_field():
    env = penv()
    st, out = run("pr_update", env, title="t" * (dw.TITLE_MAX_CHARS + 1))
    assert st == 422 and out["code"] == "TEXT_TOO_LONG" and out["field"] == "title" and out["limit"] == dw.TITLE_MAX_CHARS
    st, out = run("pr_update", env, description="d" * (dw.DESCRIPTION_MAX_CHARS + 1))
    assert st == 422 and out["code"] == "TEXT_TOO_LONG" and out["field"] == "description"
    assert not env.patches and dw.TITLE_MAX_CHARS < 256 and dw.DESCRIPTION_MAX_CHARS < 65536
    assert run("pr_update", penv(), description="d" * dw.DESCRIPTION_MAX_CHARS)[0] == 200


@pytest.mark.parametrize("secret", [
    TOKEN, "github_pat_" + "Z9" * 15, "AKIA" + "ABCDEFGHIJKLMNOP", "password = hunter2hunter2",
    "Authorization: Bearer abcdef1234567890", "-----BEGIN " + "RSA PRIVATE KEY-----\nabc\n-----END " + "RSA PRIVATE KEY-----",
])
def test_text_that_looks_like_a_secret_is_refused_naming_the_field_and_never_echoed(secret):
    for field in ("title", "description"):
        env = penv()
        value = f"before {secret} after" if field == "description" else f"t {secret.splitlines()[0]}"
        st, out = run("pr_update", env, **{field: value})
        assert st == 422 and out["code"] == "TEXT_LOOKS_LIKE_A_SECRET" and out["field"] == field
        blob = json.dumps(out)
        assert secret.splitlines()[0] not in blob and "hunter2" not in blob and "abcdef1234567890" not in blob
        assert not env.patches


def test_a_cci_in_the_text_that_is_not_the_tasks_current_one_is_refused_but_the_current_one_may_appear():
    for bad in (OTHER, OLD):
        env = penv()
        st, out = run("pr_update", env, description=f"see {bad} for context")
        assert st == 422 and out["code"] == "TEXT_HAS_OTHER_CCI" and out["field"] == "description"
        assert bad not in json.dumps(out) and not env.patches
    st, out = run("pr_update", penv(), title=f"{TASK} ({OTHER})")
    assert out["code"] == "TEXT_HAS_OTHER_CCI" and out["field"] == "title"
    env = penv()
    assert run("pr_update", env, description=f"the id is {CCI}")[0] == 200
    assert first_cci(env.patches[0]["body"]) == CCI


@pytest.mark.parametrize("over", [{"title": 5}, {"title": "two\nlines"}, {"title": "   "}, {"description": ["x"]}, {"description": 7}])
def test_malformed_text_arguments_are_a_400(over):
    env = penv()
    st, out = run("pr_update", env, **over)
    assert st == 400 and out["code"] == "INVALID_INPUT" and not env.patches


def test_no_answer_returns_a_title_or_a_body():
    env = penv()
    env.pr = dict(env.pr, title="a private title", body=f"a private body {CCI}")
    for verb, over in (("pr_update", {"description": "my text"}), ("pr_close", {}), ("pr_update", {})):
        st, out = run(verb, env, **over)
        text = json.dumps(out)
        assert "private" not in text and "my text" not in text and "title" not in out and "body" not in out, verb
    # and a refusal does not echo the text either
    st, out = run("pr_update", penv(), description="SECRET-DESC " + OTHER)
    assert "SECRET-DESC" not in json.dumps(out)


# ---------------------------------------------------------------------------- open: title, description, refresh


def test_open_takes_an_optional_title_and_description_when_it_creates():
    env = Env(task=task())
    st, out = dw.run("pr_open", env.deps(), PROJECT, TASK, body(pr_number=None, title="My title", description="My notes."))
    assert st == 200 and out["created"] is True and "refreshed" not in out
    create = [c for c in env.calls if c[0] == "POST" and c[1].endswith("/pulls")][0][3]
    assert create["title"] == "My title"
    assert create["body"].startswith(dw.BLOCK_BEGIN) and first_cci(create["body"]) == CCI
    assert create["body"].split(dw.BLOCK_END, 1)[1].strip() == "My notes."
    # without them: the title the desk always wrote, and a body that is only the block
    env = Env(task=task())
    dw.run("pr_open", env.deps(), PROJECT, TASK, body(pr_number=None))
    create = [c for c in env.calls if c[0] == "POST" and c[1].endswith("/pulls")][0][3]
    assert create["title"].startswith(TASK) and create["body"].endswith(dw.BLOCK_END + "\n")


def test_open_refuses_bad_text_before_any_github_call():
    for over in ({"title": "x" * 300}, {"description": TOKEN}, {"description": OTHER}):
        env = Env(task=task())
        st, out = dw.run("pr_open", env.deps(), PROJECT, TASK, body(pr_number=None, **over))
        assert st == 422 and not env.calls and not env.advances


def stale_open_env(**over):
    env = penv(task=task(status="committed", history=list(HISTORY)), **over)
    env.open_prs = [dict(env.pr, body=f"## {TASK}\n\nCommit-complete: {OLD}\n\nHand notes.\n", head={"ref": "agent/x", "sha": SHA})]
    env.pr = env.open_prs[0]
    return env


def test_open_on_an_open_pr_with_an_older_cci_of_this_task_replaces_only_the_cci_and_says_refreshed():
    env = stale_open_env()
    st, out = dw.run("pr_open", env.deps(), PROJECT, TASK, body(pr_number=None))
    assert st == 200 and out["refreshed"] is True and out["created"] is False and out["resumed"] is True
    patch = env.patches[0]
    assert set(patch) == {"body"}  # the title is untouched
    assert patch["body"] == f"## {TASK}\n\nCommit-complete: {CCI}\n\nHand notes.\n"
    assert not [c for c in env.calls if c[0] == "POST" and c[1].endswith("/pulls")]
    assert env.advances and env.advances[0]["target_status"] == "pr"  # the task still advances to pr


def test_the_refresh_needs_the_pr_to_be_this_tasks_in_every_way_else_the_409_stays():
    cases = {
        "an old CCI that is not in this task's history": dict(body=f"Commit-complete: {OTHER}\n"),
        "a head tip that is not the validated commit": dict(head={"ref": "agent/x", "sha": "d" * 40}),
        "a pull request from another repo": dict(head={"ref": "agent/x", "sha": SHA, "repo": {"full_name": "someone/fork"}}),
        "a pull request in another repo": dict(base={"ref": "v4/main", "repo": {"full_name": "NX-2021-L/elsewhere", "default_branch": "main"}}),
    }
    for why, change in cases.items():
        env = stale_open_env()
        env.open_prs = [dict(env.open_prs[0], **change)]
        st, out = dw.run("pr_open", env.deps(), PROJECT, TASK, body(pr_number=None))
        assert st == 409 and out["code"] == "PR_EXISTS" and not env.patches, why
    env = stale_open_env()
    env.task = task(status="committed", history=[])  # no history at all: the old CCI is nobody's
    st, out = dw.run("pr_open", env.deps(), PROJECT, TASK, body(pr_number=None))
    assert st == 409 and out["code"] == "PR_EXISTS"


def test_a_refresh_with_text_sets_the_text_too():
    env = stale_open_env()
    st, out = dw.run("pr_open", env.deps(), PROJECT, TASK, body(pr_number=None, title="New title", description="New notes."))
    assert st == 200 and out["refreshed"] is True
    patch = env.patches[0]
    assert patch["title"] == "New title" and first_cci(patch["body"]) == CCI and patch["body"].endswith("New notes.\n")


def test_an_open_that_resumes_a_current_pr_without_text_writes_nothing():
    env = penv(task=task(status="committed", history=list(HISTORY)))
    env.open_prs = [dict(env.pr, head={"ref": "agent/x", "sha": SHA})]
    st, out = dw.run("pr_open", env.deps(), PROJECT, TASK, body(pr_number=None))
    assert st == 200 and out["resumed"] is True and "refreshed" not in out and not env.patches


# ---------------------------------------------------------------------------- close and reopen


def test_close_closes_the_tasks_own_open_pull_request_and_keeps_the_branch():
    env = penv()
    st, out = run("pr_close", env)
    assert st == 200 and out["closed"] is True and out["branch_kept"] is True and out["state"] == "closed"
    assert env.patches == [{"state": "closed"}]
    assert not [c for c in env.calls if c[0] == "DELETE"] and not [c for c in env.calls if "/git/refs" in c[1]]
    for _m, _p, perms, _b in env.calls:
        assert "workflows" not in perms


def test_close_and_reopen_have_the_caller_checks_of_update_branch():
    for verb in ("pr_close", "pr_reopen"):
        st, out = run(verb, penv(), provider="not-a-session")
        assert st == 403 and out["code"] == "CALLER_NOT_A_SESSION", verb
        env = penv()
        env.task = task(status="pr", active_agent_session_id="ENC-SES-OTH", history=list(HISTORY))
        assert run(verb, env)[1]["code"] == "CHECKOUT_REQUIRED"
        env = penv()
        env.task = task(status="pr", github_repo="NX-2021-L/ro", history=list(HISTORY))
        assert run(verb, env)[1]["code"] == "REPO_NOT_WRITABLE"
        # a lease repo needs the lease
        env = penv(lease_body={"allowed": False, "reason": "no_lease", "lease": None})
        st, out = run(verb, env)
        assert st == 403 and out["code"] == "WRITE_VERB_NOT_ALLOWED" and not env.patches
        # the pull request must be this task's own
        env = penv()
        env.pr = dict(env.pr, body=f"Commit-complete: {OTHER}", state="closed" if verb == "pr_reopen" else "open")
        st, out = run(verb, env)
        assert st == 403 and out["code"] == "PR_NOT_THIS_TASKS" and not env.patches
        # a production base is never touched
        env = penv()
        env.pr = dict(env.pr, base={"ref": "main", "repo": {"full_name": REPO, "default_branch": "main"}},
                      state="closed" if verb == "pr_reopen" else "open")
        st, out = run(verb, env)
        assert st == 403 and out["code"] == "PRODUCTION_IS_IOS" and not env.patches


def test_close_matches_an_older_cci_of_this_task():
    env = penv()
    env.pr = dict(env.pr, body=f"Commit-complete: {OLD}")
    assert run("pr_close", env)[0] == 200


def test_close_of_a_pull_request_that_is_not_open_is_refused():
    st, out = run("pr_close", penv(pr=dict(Env().pr, state="closed")))
    assert st == 409 and out["code"] == "NOT_OPEN"


def test_reopen_reopens_the_tasks_own_closed_pull_request():
    env = penv()
    env.pr = dict(env.pr, state="closed", merged=False)
    st, out = run("pr_reopen", env)
    assert st == 200 and out["reopened"] is True and out["state"] == "open"
    assert env.patches == [{"state": "open"}]


def test_reopen_is_refused_for_a_merged_pull_request_an_open_one_and_a_deleted_head_branch():
    env = penv()
    env.pr = dict(env.pr, state="closed", merged=True)
    st, out = run("pr_reopen", env)
    assert st == 409 and out["code"] == "NOT_REOPENABLE" and not env.patches
    st, out = run("pr_reopen", penv())
    assert st == 409 and out["code"] == "NOT_CLOSED"
    env = penv(patch_status=422, patch_data={"message": "Validation Failed: head branch was deleted"})
    env.pr = dict(env.pr, state="closed", merged=False)
    st, out = run("pr_reopen", env)
    assert st == 409 and out["code"] == "NOT_REOPENABLE" and "head branch" in out["message"]


def test_a_github_failure_on_the_patch_is_a_typed_error_not_a_bare_500():
    env = penv(patch_status=500, patch_data={"message": "boom"})
    st, out = run("pr_update", env, description="x")
    assert st == 502 and out["code"] == "UPSTREAM_GITHUB"
    env = penv(patch_status=403, patch_data={"message": "Resource not accessible by integration"})
    st, out = run("pr_close", env)
    assert out["success"] is False and out["code"] in ("UPSTREAM_GITHUB", "WORKFLOW_CHANGE_NEEDS_HUMAN")


def test_the_new_verbs_fail_closed_when_the_desk_is_not_configured():
    for verb in ("pr_update", "pr_close", "pr_reopen"):
        env = penv()
        st, out = dw.run(verb, env.deps(lease_repos=frozenset()), PROJECT, TASK, body())
        assert st == 503 and out["code"] == "DESK_NOT_CONFIGURED" and not env.calls


def test_the_tokens_of_the_new_calls_are_the_two_scopes_and_never_workflows():
    seen = []
    for verb, over in (("pr_update", {"description": "x"}), ("pr_close", {})):
        env = penv()
        run(verb, env, **over)
        seen += env.calls
    env = penv()
    env.pr = dict(env.pr, state="closed")
    run("pr_reopen", env)
    seen += env.calls
    for method, _path, perms, _b in seen:
        assert perms in (dw.READ_PERMISSIONS, dw.WRITE_PERMISSIONS) and "workflows" not in perms
        if method == "PATCH":
            assert perms == dw.WRITE_PERMISSIONS


def test_the_routes_and_the_verb_table_carry_the_three_new_verbs():
    assert {"pr_update", "pr_close", "pr_reopen"} <= set(dw.VERBS)
    root = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
    for name in ("03-api.yaml", "03-api-import-escalation-authorizer-p01.yaml"):
        text = open(os.path.join(root, "infrastructure", "cloudformation", name)).read()
        for verb in ("pr_update", "pr_close", "pr_reopen"):
            for method in ("POST", "OPTIONS"):
                assert f"RouteKey: {method} /api/v1/checkout/{{project}}/task/{{taskId}}/{verb}\n" in text, (name, method, verb)


# ---------------------------------------------------------------------------- reopen: the head moved


def test_reopen_of_a_pull_request_whose_head_moved_still_reopens_and_says_so():
    env = penv()
    env.pr = dict(env.pr, state="closed", merged=False, head={"ref": "agent/x", "sha": "d" * 40})
    env.task = task(status="pr", history=list(HISTORY), commit_sha=SHA)
    st, out = run("pr_reopen", env)
    assert st == 200 and out["reopened"] is True
    assert out["head_moved_since_validation"] is True and out["head_sha"] == "d" * 40 and out["validated_commit"] == SHA
    env = penv()
    env.pr = dict(env.pr, state="closed", merged=False, head={"ref": "agent/x", "sha": SHA})
    env.task = task(status="pr", history=list(HISTORY), commit_sha=SHA)
    st, out = run("pr_reopen", env)
    assert st == 200 and "head_moved_since_validation" not in out


# ---------------------------------------------------------------------------- merge on io's word with no run at all


from test_desk_writes_io_word_t66_0n import Log, run_merge, word_env  # noqa: E402

NOW = 1798000000.0


def stamp(offset):
    import time as _t
    return _t.strftime("%Y-%m-%dT%H:%M:%SZ", _t.gmtime(NOW + offset))


@pytest.fixture
def clock(monkeypatch):
    monkeypatch.setattr(dw, "_now", lambda: NOW)


def no_ci_env(state="clean", updated_offset=-600):
    env = word_env(runs=[])
    env.pr = dict(env.pr, mergeable_state=state, updated_at=stamp(updated_offset))
    return env


def test_zero_runs_are_accepted_on_io_word_when_clean_and_quiet_and_the_audit_and_answer_say_so(clock):
    env = no_ci_env()
    (st, out), log = run_merge(env)
    assert st == 200 and out["merged"] is True and out["on_io_word"] is True and out["checks"] == "none"
    assert "checks: none" in log.lines[0][2]
    assert [c for c in env.calls if c[0] == "PUT"]


def test_a_run_of_checks_still_leaves_no_checks_note(clock):
    env = word_env()
    env.pr = dict(env.pr, mergeable_state="clean", updated_at=stamp(-600))
    (st, out), log = run_merge(env)
    assert st == 200 and "checks" not in out and "checks:" not in log.lines[0][2]


@pytest.mark.parametrize("state", ["blocked", "behind", "dirty", "unstable", "unknown", "draft", "has_hooks"])
def test_zero_runs_with_any_other_mergeable_state_refuse_and_say_why(clock, state):
    env = no_ci_env(state=state)
    (st, out), log = run_merge(env)
    assert st == 409 and out["code"] == "CHECKS_NOT_GREEN" and not [c for c in env.calls if c[0] == "PUT"] and not log.lines
    assert "no Actions run exists" in out["message"] and "mergeable_state" in out["message"] and state in out["message"]


def test_zero_runs_on_a_pull_request_changed_less_than_three_minutes_ago_refuse_and_say_why(clock):
    for offset in (-1, -60, -179):
        env = no_ci_env(updated_offset=offset)
        (st, out), log = run_merge(env)
        assert st == 409 and out["code"] == "CHECKS_NOT_GREEN" and "180 seconds" in out["message"] and not log.lines, offset
    (st, out), _ = run_merge(no_ci_env(updated_offset=-180))
    assert st == 200


def test_zero_runs_with_no_updated_at_refuse(clock):
    env = no_ci_env()
    env.pr = {k: v for k, v in env.pr.items() if k != "updated_at"}
    (st, out), _ = run_merge(env)
    assert st == 409 and out["code"] == "CHECKS_NOT_GREEN"


def test_zero_runs_without_io_word_are_refused_exactly_as_before(clock):
    env = no_ci_env()
    st, out = dw.run("pr_merge", env.deps(), PROJECT, TASK, body())
    assert out["code"] != "CHECKS_NOT_GREEN"  # the lease gate answers first on this repo
    plain = Env(task=task(status="pr"), lease_body={"allowed": True, "reason": "ok", "lease": {"merge_when_green": True}}, runs=[])
    plain.pr = dict(plain.pr, mergeable_state="clean", updated_at=stamp(-600))
    st, out = dw.run("pr_merge", plain.deps(), PROJECT, TASK, body())
    assert st == 409 and out["code"] == "CHECKS_NOT_GREEN" and "no Actions run exists on the head commit yet" in out["message"]
    assert "on io's word" not in out["message"]


def test_an_incomplete_or_failing_run_list_is_never_read_as_no_ci(clock):
    for runs, total in (([Env.run(1, "CI", "push", "completed", "failure")], None), ([], 3)):
        env = no_ci_env()
        env.runs, env.runs_total = runs, total
        (st, out), log = run_merge(env)
        assert st == 409 and out["code"] == "CHECKS_NOT_GREEN" and not log.lines


# ---------------------------------------------------------------------------- ownership: a history line proves nothing

SOMEONE_ELSES = "CCI-" + "7" * 32


def with_history(extra, **over):
    env = penv(**over)
    env.task = task(status="pr", history=list(HISTORY) + extra)
    return env


def worklog(text):
    return {"description": text, "status": "worklog", "timestamp": "2026-12-23T09:30:00Z"}


def test_a_worklog_that_names_another_tasks_cci_does_not_make_that_pull_request_this_tasks():
    env = with_history([worklog(f"[INFO] handed off to the review lane; their pull request carries {SOMEONE_ELSES}")])
    env.tokens[SOMEONE_ELSES] = token("ENC-TSK-SOMEONE-ELSE")
    env.pr = dict(env.pr, body=f"Commit-complete: {SOMEONE_ELSES}\n")
    for verb, over in (("pr_update", {"description": "x"}), ("pr_close", {})):
        st, out = run(verb, env, **over)
        assert st == 403 and out["code"] == "PR_NOT_THIS_TASKS" and not env.patches, verb
    env.pr = dict(env.pr, state="closed")
    st, out = run("pr_reopen", env)
    assert st == 403 and out["code"] == "PR_NOT_THIS_TASKS" and not env.patches


def test_a_worklog_that_imitates_the_services_own_sentence_does_not_count_either():
    imitation = f"Field 'commit_complete_id' set to '{SOMEONE_ELSES}' [provider={SES}]"
    env = with_history([worklog(imitation), {"description": imitation, "status": "worklog", "timestamp": "2026-12-23T09:31:00Z"}])
    env.tokens[SOMEONE_ELSES] = token("ENC-TSK-SOMEONE-ELSE")
    env.pr = dict(env.pr, body=f"Commit-complete: {SOMEONE_ELSES}\n")
    st, out = run("pr_update", env, description="x")
    assert st == 403 and out["code"] == "PR_NOT_THIS_TASKS" and not env.patches
    # a CCI nobody issued at all
    invented = "CCI-" + "5" * 32
    env = with_history([worklog(f"Field 'commit_complete_id' set to '{invented}' [provider={SES}]")])
    env.pr = dict(env.pr, body=f"Commit-complete: {invented}\n")
    st, out = run("pr_close", env)
    assert st == 403 and out["code"] == "PR_NOT_THIS_TASKS" and not env.patches


def test_open_does_not_refresh_a_pull_request_that_carries_another_tasks_cci_named_in_a_worklog():
    env = stale_open_env()
    env.task = task(status="committed", history=list(HISTORY) + [worklog(f"see {SOMEONE_ELSES} (review)")])
    env.tokens[SOMEONE_ELSES] = token("ENC-TSK-SOMEONE-ELSE")
    env.open_prs = [dict(env.open_prs[0], body=f"Commit-complete: {SOMEONE_ELSES}\n")]
    st, out = dw.run("pr_open", env.deps(), PROJECT, TASK, body(pr_number=None))
    assert st == 409 and out["code"] == "PR_EXISTS" and not env.patches


def test_a_foreign_cci_in_the_body_is_not_replaced_or_stripped_even_when_a_worklog_names_it():
    env = with_history([worklog(f"note {SOMEONE_ELSES}")])
    env.tokens[SOMEONE_ELSES] = token("ENC-TSK-SOMEONE-ELSE")
    env.pr = dict(env.pr, body=f"Commit-complete: {OLD}\n\nSee also {SOMEONE_ELSES}.\n")
    st, out = run("pr_update", env)
    assert st == 200
    text = env.patches[0]["body"]
    assert SOMEONE_ELSES in text and OLD not in text  # only this task's own CCI was replaced


@pytest.mark.parametrize("record", [
    token("ENC-TSK-SOMEONE-ELSE"), token(project="finance"), token(kind="CAI"), None, {"task_id": TASK}, "not a dict",
])
def test_an_older_cci_counts_only_when_the_token_record_says_it_was_issued_to_this_task_in_this_project(record):
    env = penv()
    env.tokens[OLD] = record
    env.pr = dict(env.pr, body=f"Commit-complete: {OLD}\n")
    st, out = run("pr_update", env, description="x")
    assert st == 403 and out["code"] == "PR_NOT_THIS_TASKS" and not env.patches


def test_with_no_token_lookup_or_a_failing_one_no_older_cci_counts_but_the_current_one_still_does():
    env = penv(token_exc=RuntimeError("table unavailable"))
    env.pr = dict(env.pr, body=f"Commit-complete: {OLD}\n")
    st, out = run("pr_update", env, description="x")
    assert st == 403 and out["code"] == "PR_NOT_THIS_TASKS"
    env = penv(token_exc=RuntimeError("table unavailable"))
    assert run("pr_update", env, description="x")[0] == 200  # the task's own current CCI needs no lookup
    env = penv()
    env.pr = dict(env.pr, body=f"Commit-complete: {OLD}\n")
    deps = env.deps()
    import dataclasses
    st, out = dw.run("pr_close", dataclasses.replace(deps, lookup_cci=None), PROJECT, TASK, body())
    assert st == 403 and out["code"] == "PR_NOT_THIS_TASKS"


def test_only_the_newest_history_candidates_are_looked_up():
    lines = [worklog(f"noise CCI-{i:032x}") for i in range(dw.HISTORY_CCI_CANDIDATES + 15)]
    env = with_history(lines)
    seen = []
    orig = env.lookup_cci
    env.lookup_cci = lambda c: (seen.append(c), orig(c))[1]
    run("pr_update", env, description="x")
    assert 0 < len(seen) <= dw.HISTORY_CCI_CANDIDATES
    assert f"CCI-{dw.HISTORY_CCI_CANDIDATES + 14:032x}" in seen  # newest first


def test_held_ccis_lists_this_tasks_own_oldest_first_and_the_current_last():
    env = penv()
    current, held = dw.held_ccis(env.deps(), PROJECT, TASK, env.task)
    assert current == CCI and held == [OLD, CCI]


def test_the_lambda_wires_the_token_lookup():
    import importlib.util
    spec = importlib.util.spec_from_file_location("checkout_lf_t66_0q_wiring", os.path.join(HERE, "lambda_function.py"))
    lf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lf)
    assert lf._desk_deps().lookup_cci is lf._desk_lookup_cci
    lf._lookup_token = lambda cci: {"token_type": "CCI", "task_id": "T", "project_id": "p", "asked": cci}
    assert lf._desk_lookup_cci("CCI-" + "1" * 32)["asked"] == "CCI-" + "1" * 32
