"""ENC-TSK-U07 (DOC-0084FDA399CA G1 and G2): github.pr.ready and github.pr.label.

Same fakes as test_desk_writes_io_word_t66_0n.py. The rules under test: pr_ready takes a draft out of draft with a token that
has pull_requests write and nothing else; on the task's own pull request into the working branch it needs no word, on any other
pull request or a production base it needs io_word with head_sha; pr_label touches only cost-approved and cost-approved-prod,
always on io_word with head_sha; both write the audit line before the GitHub call and refuse if it cannot be written; no other
verb mints with the new rights, and nothing under the new verbs ever carries contents or workflows.
"""
import dataclasses
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))

import desk_writes as dw  # noqa: E402
from test_desk_writes_io_word_t66_0n import Log  # noqa: E402
from test_desk_writes_t66_0b import PROJECT, SHA, TASK, Env, body, task  # noqa: E402

NODE = "PR_kwDOtest"
HEAD2 = "d" * 40


class RLEnv(Env):
    """Env plus the three calls the new verbs make."""

    def __init__(self, **over):
        self.graphql_data = {"data": {"markPullRequestReadyForReview": {"pullRequest": {"number": 7, "isDraft": False}}}}
        self.graphql_status = 200
        self.label_post = (200, [{"name": "cost-approved"}, {"name": "target:gamma"}])
        self.label_delete_status = 200
        super().__init__(**over)
        self.pr = dict(self.pr, node_id=NODE)

    def gh(self, method, path, perms, body):
        if method == "POST" and path == dw.GRAPHQL_PATH:
            self.calls.append((method, path, dict(perms), body))
            return self.graphql_status, self.graphql_data
        if method == "POST" and re.search(r"/issues/\d+/labels$", path):
            self.calls.append((method, path, dict(perms), body))
            return self.label_post
        if method == "DELETE" and re.search(r"/issues/\d+/labels/", path):
            self.calls.append((method, path, dict(perms), body))
            return self.label_delete_status, {}
        return super().gh(method, path, perms, body)


def draft_env(**over):
    env = RLEnv(**over)
    env.pr = dict(env.pr, draft=True)
    return env


def go(verb, env, log=None, lease_repos=None, **over):
    log = Log() if log is None else log
    deps = dataclasses.replace(env.deps(**({"lease_repos": lease_repos} if lease_repos is not None else {})), log=log)
    return dw.run(verb, deps, PROJECT, TASK, body(**over)), log


def word(**over):
    return dict({"io_word": True, "head_sha": SHA}, **over)


def writes(env):
    return [c for c in env.calls if c[0] in ("POST", "DELETE", "PUT", "PATCH")]


# ---------------------------------------------------------------------------- pr_ready


def test_ready_on_the_tasks_own_pr_needs_no_word_and_uses_only_pull_requests_write():
    env = draft_env()
    (st, out), log = go("pr_ready", env)
    assert st == 200 and out["ready"] is True and out["already_ready"] is False and "on_io_word" not in out
    w = writes(env)
    assert len(w) == 1 and w[0][1] == dw.GRAPHQL_PATH and w[0][2] == {"pull_requests": "write"}
    assert w[0][3]["variables"] == {"id": NODE} and w[0][3][dw.GRAPHQL_REPO_KEY] == "NX-2021-L/enceladus"
    assert "markPullRequestReadyForReview" in w[0][3]["query"]
    assert not log.lines  # no io_word, no audit line


def test_ready_on_a_pr_that_is_not_the_tasks_needs_io_word_and_says_so():
    env = draft_env()
    env.pr = dict(env.pr, body="Commit-complete: CCI-" + "e" * 32)
    (st, out), _ = go("pr_ready", env)
    assert st == 403 and out["code"] == "PR_NOT_THIS_TASKS" and "io_word true" in out["message"] and not writes(env)
    env = draft_env()
    env.pr = dict(env.pr, body="Commit-complete: CCI-" + "e" * 32)
    (st, out), log = go("pr_ready", env, **word())
    assert st == 200 and out["ready"] is True and out["on_io_word"] is True and len(log.lines) == 1


def test_ready_on_a_production_base_needs_io_word():
    env = draft_env()
    env.pr = dict(env.pr, base={"ref": "main", "repo": {"full_name": "NX-2021-L/enceladus", "default_branch": "main"}})
    (st, out), _ = go("pr_ready", env)
    assert st == 403 and out["code"] == "PRODUCTION_IS_IOS" and "io_word true" in out["message"] and not writes(env)
    (st, out), log = go("pr_ready", env, **word())
    assert st == 200 and out["ready"] is True and out["on_io_word"] is True
    assert "[IO-WORD-READY]" in log.lines[0][2] and "base main" in log.lines[0][2]


def test_ready_audit_line_comes_before_the_github_call_and_a_failed_audit_stops_it():
    env = draft_env()
    order = []

    class Ordered(Log):
        def __call__(self, *a):
            order.append(len(env.calls))  # how many GitHub calls had happened when the audit line was written
            return super().__call__(*a)

    (st, out), _ = go("pr_ready", env, log=Ordered(), **word())
    assert st == 200 and len(order) == 1
    assert all(c[0] == "GET" for c in env.calls[: order[0]])  # only reads before the audit line
    assert env.calls[order[0]][1] == dw.GRAPHQL_PATH  # the first write follows it
    env = draft_env()
    (st, out), _ = go("pr_ready", env, log=Log(status=500), **word())
    assert st == 503 and out["code"] == "AUDIT_WRITE_FAILED" and not writes(env)
    env = draft_env()
    deps = dataclasses.replace(env.deps(), log=None)
    st, out = dw.run("pr_ready", deps, PROJECT, TASK, body(**word()))
    assert st == 503 and out["code"] == "AUDIT_WRITE_FAILED" and not writes(env)


def test_ready_with_a_head_that_moved_or_a_pr_that_is_not_open_changes_nothing():
    env = draft_env()
    (st, out), _ = go("pr_ready", env, **word(head_sha=HEAD2))
    assert st == 409 and out["code"] == "HEAD_MOVED" and not writes(env)
    env = draft_env()
    env.pr = dict(env.pr, state="closed")
    (st, out), _ = go("pr_ready", env)
    assert st == 409 and out["code"] == "NOT_OPEN" and not writes(env)


def test_ready_on_a_pr_that_is_already_ready_is_a_quiet_success_with_no_write_and_no_audit():
    env = RLEnv()  # draft False
    (st, out), log = go("pr_ready", env, **word())
    assert st == 200 and out["already_ready"] is True and out["ready"] is True
    assert not writes(env) and not log.lines


def test_ready_reports_a_graphql_error_and_a_http_refusal_without_claiming_success():
    env = draft_env(graphql_data={"errors": [{"message": "Resource not accessible"}]})
    (st, out), _ = go("pr_ready", env)
    assert st == 502 and out["code"] == "UPSTREAM_GITHUB"
    env = draft_env(graphql_status=403, graphql_data={"message": "Resource not accessible by integration"})
    (st, out), _ = go("pr_ready", env)
    assert st >= 400 and out["success"] is False


def test_ready_still_runs_the_caller_checks():
    env = draft_env(task=task(active_agent_session=False))
    (st, out), _ = go("pr_ready", env)
    assert st == 403 and out["code"] == "CHECKOUT_REQUIRED" and not writes(env)
    env = draft_env()
    (st, out), _ = go("pr_ready", env, provider="not-a-session")
    assert st == 403 and out["code"] == "CALLER_NOT_A_SESSION"


# ---------------------------------------------------------------------------- pr_label


@pytest.mark.parametrize("label", ["cost-approved", "cost-approved-prod"])
def test_label_adds_an_allowed_label_on_io_word_with_pull_requests_write_only(label):
    env = RLEnv()
    (st, out), log = go("pr_label", env, label=label, **word())
    assert st == 200 and out["label"] == label and out["added"] is True and out["on_io_word"] is True
    w = writes(env)
    assert len(w) == 1 and w[0][0] == "POST" and w[0][1].endswith("/issues/7/labels") and w[0][3] == {"labels": [label]}
    assert w[0][2] == {"pull_requests": "write"}
    assert "[IO-WORD-LABEL]" in log.lines[0][2] and label in log.lines[0][2] and "add" in log.lines[0][2]
    assert out["cost_labels"] == ["cost-approved"]  # only allow-listed names are ever echoed


def test_label_removes_and_a_missing_label_is_a_quiet_success():
    env = RLEnv()
    (st, out), log = go("pr_label", env, label="cost-approved", remove=True, **word())
    assert st == 200 and out["removed"] is True
    w = writes(env)[0]
    assert w[0] == "DELETE" and w[1].endswith("/issues/7/labels/cost-approved") and w[2] == {"pull_requests": "write"}
    assert "remove" in log.lines[0][2]
    env = RLEnv(label_delete_status=404)
    (st, out), _ = go("pr_label", env, label="cost-approved-prod", remove=True, **word())
    assert st == 200 and out["removed"] is False and out["already_absent"] is True


@pytest.mark.parametrize("bad", ["bug", "target:gamma", "cost-approved ", "COST-APPROVED", "cost-approved-prod,bug", "", None, 7, ["cost-approved"]])
def test_label_refuses_every_other_name_before_any_call(bad):
    env = RLEnv()
    (st, out), log = go("pr_label", env, label=bad, **word())
    assert st == 403 and out["code"] == "LABEL_NOT_ALLOWED" and out["allowed"] == ["cost-approved", "cost-approved-prod"]
    assert not writes(env) and not log.lines


def test_label_without_io_word_is_refused_even_on_the_tasks_own_pr():
    env = RLEnv()
    (st, out), log = go("pr_label", env, label="cost-approved")
    assert st == 403 and out["code"] == "LABEL_NEEDS_IO_WORD" and "io_word true" in out["message"]
    assert not writes(env) and not log.lines
    # a half-formed call is not io's word either
    (st, out), _ = go("pr_label", RLEnv(), label="cost-approved", io_word=False, head_sha=SHA)
    assert st == 400


def test_label_audit_line_first_and_a_failed_audit_labels_nothing():
    env = RLEnv()
    (st, out), _ = go("pr_label", env, log=Log(exc=RuntimeError("down")), label="cost-approved", **word())
    assert st == 503 and out["code"] == "AUDIT_WRITE_FAILED" and not writes(env)
    env = RLEnv()
    (st, out), _ = go("pr_label", env, label="cost-approved", **word(head_sha=HEAD2))
    assert st == 409 and out["code"] == "HEAD_MOVED" and not writes(env)
    env = RLEnv()
    env.pr = dict(env.pr, merged=True, state="closed")
    (st, out), _ = go("pr_label", env, label="cost-approved", **word())
    assert st == 409 and out["code"] == "NOT_OPEN" and not writes(env)


def test_label_works_on_a_pr_into_the_production_branch_on_io_word():
    env = RLEnv()
    env.pr = dict(env.pr, base={"ref": "main", "repo": {"full_name": "NX-2021-L/enceladus", "default_branch": "main"}})
    (st, out), _ = go("pr_label", env, label="cost-approved-prod", **word())
    assert st == 200 and out["added"] is True


def test_label_remove_must_be_a_boolean():
    (st, out), _ = go("pr_label", RLEnv(), label="cost-approved", remove="yes", **word())
    assert st == 400 and out["code"] == "INVALID_INPUT"


# ---------------------------------------------------------------------------- the rights stay narrow


def test_the_new_rights_are_narrow_and_no_other_verb_mints_with_them():
    assert dw.READY_PERMISSIONS == {"pull_requests": "write"} and dw.LABEL_PERMISSIONS == {"pull_requests": "write"}
    assert dw.ALLOWED_LABELS == ("cost-approved", "cost-approved-prod")
    assert {"pr_ready", "pr_label"} <= set(dw.VERBS)
    for perms in (dw.READY_PERMISSIONS, dw.LABEL_PERMISSIONS):
        assert "contents" not in perms and "workflows" not in perms
    env = RLEnv()
    go("pr_label", env, label="cost-approved", **word())
    env2 = draft_env()
    go("pr_ready", env2)
    for e in (env, env2):
        for _m, _p, perms, _b in e.calls:
            assert "workflows" not in perms
    # the GraphQL path and the label path are reached by these two verbs only
    src = open(os.path.join(HERE, "desk_writes.py")).read()
    assert src.count("GRAPHQL_PATH,") == 1
    assert src.count("LABEL_PERMISSIONS,") == 2


def test_the_route_sends_the_graphql_call_with_the_repo_scope_and_strips_the_marker(monkeypatch):
    """lambda_function._desk_gh: the repo travels in the body, is removed, and scopes the token."""
    import importlib
    try:
        lf = importlib.import_module("lambda_function")
    except Exception as exc:  # the module needs its AWS environment; the test that needs it is skipped, not faked
        pytest.skip(f"lambda_function not importable here: {type(exc).__name__}")
    seen = {}

    def fake(config, method, path, **kw):
        seen.update(method=method, path=path, **kw)
        return 200, {}

    monkeypatch.setattr(lf, "_shared_github_request", fake)
    lf._desk_gh("POST", dw.GRAPHQL_PATH, {"pull_requests": "write"}, {"query": "q", "variables": {}, dw.GRAPHQL_REPO_KEY: "NX-2021-L/enceladus"})
    assert seen["path"] == "/graphql" and dw.GRAPHQL_REPO_KEY not in seen["body"]
    assert seen["scope"] == {"repositories": ["enceladus"], "permissions": {"pull_requests": "write"}}
    with pytest.raises(dw.DeskWriteError):
        lf._desk_gh("POST", dw.GRAPHQL_PATH, {"pull_requests": "write"}, {"query": "q"})
