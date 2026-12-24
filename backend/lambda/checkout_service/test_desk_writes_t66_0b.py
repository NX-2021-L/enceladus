"""ENC-TSK-T66-0B: the pull request desk writes (BRD DOC-DAA271DB76AF 5.5; T-8, T-9, T-21).

Nothing here touches the network or AWS: the tracker, the registry, the lease route, GitHub and the
advance are all fakes, and every value is synthetic. The strict claim check is tested against the real
gate in lambda_function.py with a fake DynamoDB.
"""
import dataclasses
import importlib.util
import json
import os
import re
import sys
import types

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))

import desk_writes as dw  # noqa: E402
from enceladus_shared import code_repos  # noqa: E402

SES = "ENC-SES-TST"
OTHER = "ENC-SES-OTH"
SCI = "SCI-" + "a" * 32
CCI = "CCI-" + "b" * 32
SHA = "c" * 40
HEAD2 = "d" * 40
PROJECT = "enceladus"
TASK = "ENC-TSK-T66-0B"
REPO = "NX-2021-L/enceladus"
# configured, but naming no repo a test uses: the desk is configured (fail closed otherwise) and a repo outside it needs no lease
NO_LEASE = frozenset({"nx-2021-l/not-a-repo-in-any-test"})

REGISTRY = code_repos.build_registry([
    {"project_id": "enceladus", "code_repos": [
        {"repo": "NX-2021-L/enceladus", "read_class": "readable", "write": True, "default_ref": "v4/main", "merge_mark": "io_word"},
    ]},
    {"project_id": "finance", "code_repos": [
        {"repo": "NX-2021-L/finance", "read_class": "readable", "write": True, "merge_mark": "when_green"},
    ]},
    {"project_id": "plain", "code_repos": [
        {"repo": "NX-2021-L/plain", "read_class": "readable", "write": True, "merge_mark": "io_word"},
    ]},
    {"project_id": "samebranch", "code_repos": [
        {"repo": "NX-2021-L/samebranch", "read_class": "readable", "write": True, "default_ref": "main", "merge_mark": "io_word"},
    ]},
    {"project_id": "readonly", "code_repos": [
        {"repo": "NX-2021-L/ro", "read_class": "readable", "write": False},
    ]},
    {"project_id": "nana", "code_repos": [
        {"repo": "NX-2021-L/nana", "read_class": "excluded", "write": True, "merge_mark": "when_green"},
    ]},
])


def task(**over):
    t = {
        "task_id": TASK, "title": "The desk write routes", "status": "committed", "deploy_target": "gamma",
        "commit_sha": SHA, "commit_complete_id": CCI, "active_agent_session": True, "active_agent_session_id": SES,
    }
    t.update(over)
    return t


class Env:
    """A fake world. ``calls`` records every GitHub call as (method, path, perms, body)."""

    def __init__(self, **over):
        self.task = task()
        self.registry = REGISTRY
        self.claim_error = None
        self.claim_exc = None
        self.task_exc = None
        self.registry_exc = None
        self.lease_body = {"allowed": True, "reason": "ok", "lease": {"repo": REPO, "session_id": SES, "merge_when_green": False}}
        self.lease_exc = None
        self.default_branch = "main"
        self.branches = [{"name": "agent/x"}]
        self.open_prs = []
        self.pr = {
            "number": 7, "html_url": "https://github.example/pr/7", "state": "open", "draft": False, "merged": False,
            "body": f"## {TASK}\n\nCommit-complete: {CCI}\n", "head": {"ref": "agent/x", "sha": SHA},
            "base": {"ref": "v4/main", "repo": {"full_name": REPO, "default_branch": "main"}},
        }
        self.runs = [self.run(1, "CI", "push", "completed", "success"), self.run(2, "Gate", "pull_request", "completed", "success")]
        self.runs_total = None
        self.merge_status = 200
        self.merge_data = {"sha": "e" * 40, "merged": True}
        self.update_status = 202
        self.update_data = {"message": "Updating pull request branch."}
        self.create_status = 201
        self.pr_files = []
        self.label_status = 200
        self.advance_status = 200
        self.calls = []
        self.advances = []
        for k, v in over.items():
            setattr(self, k, v)

    @staticmethod
    def run(i, name, event, status, conclusion, wf=None, number=None, attempt=1):
        return {"id": i, "name": name, "workflow_id": wf or i, "event": event, "status": status, "conclusion": conclusion,
                "html_url": f"https://github.example/run/{i}", "created_at": f"2026-12-23T00:00:{i:02d}Z",
                "run_number": number or i, "run_attempt": attempt}

    # -- deps
    def get_task(self, project_id, task_id):
        if self.task_exc:
            raise self.task_exc
        return (200, self.task) if self.task is not None else (404, {})

    def strict_claim(self, session_id, sci):
        if self.claim_exc:
            raise self.claim_exc
        if self.claim_error:
            raise self.claim_error

    def load_registry(self):
        if self.registry_exc:
            raise self.registry_exc
        return self.registry

    def lease(self, repo, session_id):
        if self.lease_exc:
            raise self.lease_exc
        return self.lease_body

    def gh(self, method, path, perms, body):
        self.calls.append((method, path, dict(perms), body))
        if method == "GET" and re.match(rf"^/repos/{re.escape(REPO)}$", path) or (method == "GET" and re.match(r"^/repos/[^/]+/[^/]+$", path)):
            return 200, {"default_branch": self.default_branch}
        if "/branches-where-head" in path:
            return 200, self.branches
        if method == "GET" and "/pulls?head=" in path:
            return 200, self.open_prs
        if method == "POST" and path.endswith("/pulls"):
            return self.create_status, dict(self.pr, number=9, html_url="https://github.example/pr/9", head={"ref": body["head"], "sha": SHA},
                                            base={"ref": body["base"]}, body=body["body"])
        if method == "POST" and path.endswith("/labels"):
            return self.label_status, {}
        if method == "GET" and re.search(r"/pulls/\d+/files", path):
            return 200, self.pr_files
        if method == "GET" and re.search(r"/pulls/\d+$", path):
            return 200, self.pr
        if method == "GET" and "/actions/runs" in path:
            page = int((re.search(r"[?&]page=(\d+)", path) or [0, 1])[1])
            return 200, {"total_count": self.runs_total if self.runs_total is not None else len(self.runs),
                         "workflow_runs": self.runs if page == 1 else []}
        if method == "PUT" and path.endswith("/merge"):
            return self.merge_status, self.merge_data
        if method == "PUT" and path.endswith("/update-branch"):
            return self.update_status, self.update_data
        return 500, {"message": f"unexpected {method} {path}"}

    def advance(self, project_id, task_id, body):
        self.advances.append(body)
        return self.advance_status, ({} if self.advance_status == 200 else {"error": "nope"})

    def deps(self, lease_repos=frozenset({REPO.lower()}), lease_api_base="https://coord.test/api/v1/coordination"):
        return dw.Deps(self.get_task, self.strict_claim, self.load_registry, self.lease, self.gh, self.advance, lease_repos, lease_api_base)


def body(**over):
    b = {"provider": SES, "sci": SCI, "pr_number": 7}
    b.update(over)
    return b


def call(verb, env, **over):
    return dw.run(verb, env.deps(), PROJECT, TASK, body(**over))


def code(result):
    return result[1].get("code")


# ---------------------------------------------------------------------------- T-8: open


def test_open_creates_the_pr_with_the_cci_label_and_advance():
    env = Env()
    status, out = call("pr_open", env)
    assert status == 200 and out["success"] and out["created"] and out["pr"]["number"] == 9
    create = [c for c in env.calls if c[0] == "POST" and c[1].endswith("/pulls")][0]
    assert create[3]["head"] == "agent/x" and create[3]["base"] == "v4/main"
    assert CCI in create[3]["body"] and TASK in create[3]["body"]  # the commit gate reads this, no edit by the agent
    assert re.search(r"CCI-[0-9a-f]{32}", create[3]["body"])
    assert any(c[0] == "POST" and c[1].endswith("/9/labels") and c[3] == {"labels": ["target:gamma"]} for c in env.calls)
    assert env.advances and env.advances[0]["target_status"] == "pr"
    assert env.advances[0]["transition_evidence"] == {"pr_url": "https://github.example/pr/9", "pr_id": 9}
    assert env.advances[0]["provider"] == SES and env.advances[0]["sci"] == SCI
    assert out["task"] == {"id": TASK, "status": "pr"} and out["label_applied"] is True


def test_open_base_comes_from_the_deploy_target():
    env = Env(task=task(deploy_target="gamma"))
    assert call("pr_open", env)[0] == 200
    finance = Env(task=task(deploy_target="prod", github_repo="NX-2021-L/finance"), default_branch="main", lease_body={})
    st, out = dw.run("pr_open", finance.deps(lease_repos=NO_LEASE), PROJECT, TASK, body())
    assert st == 200
    create = [c for c in finance.calls if c[0] == "POST" and c[1].endswith("/pulls")][0]
    assert create[3]["base"] == "main"  # a repo with no working ref: its default branch
    st, out = call("pr_open", Env(task=task(deploy_target="undeclared")))
    assert st == 422 and out["code"] == "BASE_UNRESOLVED"


def test_open_refuses_a_production_base_on_enceladus():
    st, out = call("pr_open", Env(task=task(deploy_target="prod")))
    assert st == 403 and out["code"] == "PRODUCTION_IS_IOS"
    assert "io" in out["message"]


def test_open_refuses_a_task_that_is_not_committed_and_names_a_moved_tip():
    st, out = call("pr_open", Env(task=task(status="in-progress")))
    assert st == 409 and out["code"] == "NOT_COMMITTED"
    st, out = call("pr_open", Env(task=task(commit_complete_id="")))
    assert st == 409 and out["code"] == "NOT_COMMITTED"
    st, out = call("pr_open", Env(branches=[]))
    assert st == 409 and out["code"] == "NOT_COMMITTED" and "moved past the task's commit" in out["message"] and SHA[:12] in out["message"]
    st, out = call("pr_open", Env(branches=[{"name": "v4/main"}]))  # only the base ends there
    assert st == 409 and out["code"] == "NOT_COMMITTED"
    st, out = call("pr_open", Env(branches=[{"name": "a"}, {"name": "b"}]))
    assert st == 409 and out["code"] == "HEAD_AMBIGUOUS"


def test_open_returns_the_existing_pr_of_another_task_as_pr_exists():
    other = {"number": 3, "html_url": "u", "state": "open", "body": "no cci here", "head": {"ref": "agent/x", "sha": SHA}, "base": {"ref": "v4/main"}}
    st, out = call("pr_open", Env(open_prs=[other]))
    assert st == 409 and out["code"] == "PR_EXISTS" and out["pr"]["number"] == 3


def test_open_when_the_advance_fails_leaves_the_pr_and_a_retry_resumes_it():
    env = Env(advance_status=409)
    st, out = call("pr_open", env)
    assert st == 502 and out["code"] == "PR_OPENED_ADVANCE_FAILED" and out["pr"]["number"] == 9
    assert not any(c[0] in ("PATCH", "DELETE") for c in env.calls)  # nothing is closed or edited

    # the retry: the PR now exists with this task's CCI and the task is still committed
    created = dict(env.pr, number=9, body=f"x {CCI} y", head={"ref": "agent/x", "sha": SHA}, base={"ref": "v4/main"})
    retry = Env(open_prs=[created])
    st, out = call("pr_open", retry)
    assert st == 200 and out["created"] is False and out["resumed"] is True
    assert not any(c[0] == "POST" and c[1].endswith("/pulls") for c in retry.calls)  # nothing created twice
    assert len(retry.advances) == 1

    # and when the first advance had in fact landed, a retry is a no-op answer
    done = Env(task=task(status="pr"), open_prs=[created])
    st, out = call("pr_open", done)
    assert st == 200 and out["resumed"] and not done.advances

    gone = Env(task=task(status="pr"))
    st, out = call("pr_open", gone)
    assert st == 409 and out["code"] == "PR_NOT_FOUND"


def test_open_does_not_return_a_title_or_a_body():
    st, out = call("pr_open", Env())
    text = json.dumps(out)
    assert "The desk write routes" not in text and CCI not in text


# ---------------------------------------------------------------------------- T-9: the caller checks


@pytest.mark.parametrize("verb", ["pr_open", "pr_merge", "pr_update_branch"])
def test_every_verb_refuses_every_caller_case_before_touching_github(verb):
    # a provider that is not an ENC-SES id
    for provider in ("", "user", "coordination_dispatch", "system:arc-walker", "enc-ses-tst"):
        env = Env()
        st, out = dw.run(verb, env.deps(), PROJECT, TASK, body(provider=provider))
        assert st == 403 and out["code"] == "CALLER_NOT_A_SESSION", provider
        assert env.calls == []
    # a missing claim id, and another session's claim id: the gate says no
    for mode in ("missing_sci", "session_mismatch"):
        env = Env(claim_error=dw.DeskWriteError(403, "SCI_REQUIRED", "no", sci_failure_mode=mode))
        st, out = call(verb, env)
        assert st == 403 and out["code"] == "SCI_REQUIRED" and out["sci_failure_mode"] == mode
        assert env.calls == []
    # a session that is not the checkout holder
    env = Env(task=task(active_agent_session_id=OTHER))
    st, out = call(verb, env)
    assert st == 403 and out["code"] == "CHECKOUT_REQUIRED" and env.calls == []
    env = Env(task=task(active_agent_session=False, active_agent_session_id=""))
    assert call(verb, env)[1]["code"] == "CHECKOUT_REQUIRED"
    # no lease: never, revoked, expired, retired, another holder, and a declared delivery type counts for nothing
    # (G7: pr_open and pr_update need no lease for the task's own pull request; test_desk_writes_no_lease_g7.py covers them)
    for reason in () if verb in ("pr_open", "pr_update") else ("no_lease", "revoked", "expired", "session_retired", "session_not_holder", "session_unknown"):
        env = Env(lease_body={"allowed": False, "reason": reason, "lease": None, "rule": "ask for the lease: file delivery_lease"})
        st, out = call(verb, env, agent_type="delivery")
        assert st == 403 and out["code"] == "WRITE_VERB_NOT_ALLOWED" and out["lease_reason"] == reason, reason
        assert "delivery_lease" in out["message"] and env.calls == []
    # the lease route down or slow: refused
    env = Env(lease_exc=TimeoutError("slow"))
    st, out = call(verb, env)
    if verb != "pr_open":
        assert st == 503 and out["code"] == "LEASE_CHECK_FAILED" and env.calls == []


def test_the_strict_claim_gate_has_no_pass_for_old_sessions_missing_or_foreign_claims():
    spec = importlib.util.spec_from_file_location("checkout_lf_t66", os.path.join(HERE, "lambda_function.py"))
    lf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lf)
    sessions = {
        SES: {"session_id": SES, "created_at": "2026-06-01T00:00:00Z", "status": "claimed"},  # older than the SCI epoch
        OTHER: {"session_id": OTHER, "created_at": "2026-12-01T00:00:00Z", "status": "claimed"},
        "ENC-SES-RET": {"session_id": "ENC-SES-RET", "created_at": "2026-12-01T00:00:00Z", "status": "retired"},
    }
    tokens = {
        SCI: {"token_id": SCI, "token_type": "SCI", "session_id": SES, "revoked": False, "ttl": 4102444800},
        "SCI-" + "9" * 32: {"token_id": "x", "token_type": "SCI", "session_id": OTHER, "revoked": False, "ttl": 4102444800},
    }
    lf._get_agent_session = lambda sid: sessions.get(sid)
    lf._lookup_sci = lambda sid: tokens.get(sid)
    lf._touch_session_activity = lambda sid: None

    # the ordinary gate passes an old session with no claim id; the desk's gate does not
    assert lf._validate_sci_gate(SES, None) is None
    with pytest.raises(lf._desk_writes.DeskWriteError) as err:
        lf._desk_strict_claim(SES, None)
    assert err.value.status == 403 and err.value.details["sci_failure_mode"] == "missing_sci"
    lf._desk_strict_claim(SES, SCI)  # a valid claim passes
    with pytest.raises(lf._desk_writes.DeskWriteError) as err:  # another session's claim id
        lf._desk_strict_claim(SES, "SCI-" + "9" * 32)
    assert err.value.details["sci_failure_mode"] == "session_mismatch"
    with pytest.raises(lf._desk_writes.DeskWriteError) as err:  # an unknown claim id
        lf._desk_strict_claim(SES, "SCI-" + "8" * 32)
    assert err.value.details["sci_failure_mode"] == "unknown_sci"
    with pytest.raises(lf._desk_writes.DeskWriteError) as err:  # a retired session
        lf._desk_strict_claim("ENC-SES-RET", SCI)
    assert err.value.details["sci_failure_mode"] == "session_not_live"
    with pytest.raises(lf._desk_writes.DeskWriteError):  # a session that does not exist
        lf._desk_strict_claim("ENC-SES-NOPE", SCI)


# ---------------------------------------------------------------------------- T-21: the repo


def test_an_unregistered_or_read_only_repo_gets_no_write_verb():
    for verb in ("pr_open", "pr_merge", "pr_update_branch"):
        env = Env(task=task(github_repo="NX-2021-L/not-listed"))
        st, out = dw.run(verb, env.deps(lease_repos=NO_LEASE), PROJECT, TASK, body())
        assert st == 404 and out["code"] == "REPO_NOT_REGISTERED" and env.calls == []
        env = Env(task=task(github_repo="NX-2021-L/ro"))
        st, out = dw.run(verb, env.deps(lease_repos=NO_LEASE), PROJECT, TASK, body())
        assert st == 403 and out["code"] == "REPO_NOT_WRITABLE" and env.calls == []


def test_a_project_with_no_repo_of_its_own_inherits_nothing():
    env = Env(registry=code_repos.build_registry([
        {"project_id": "parent", "code_repos": [{"repo": "NX-2021-L/enceladus", "read_class": "readable", "write": True}]}]))
    st, out = dw.run("pr_open", env.deps(lease_repos=NO_LEASE), "child-project", TASK, body())
    assert st == 404 and out["code"] == "REPO_NOT_REGISTERED" and env.calls == []
    two = Env(registry=code_repos.build_registry([{"project_id": PROJECT, "code_repos": [
        {"repo": "NX-2021-L/a", "read_class": "readable", "write": True}, {"repo": "NX-2021-L/b", "read_class": "readable", "write": True}]}]))
    st, out = dw.run("pr_open", two.deps(lease_repos=NO_LEASE), PROJECT, TASK, body())
    assert st == 422 and out["code"] == "REPO_AMBIGUOUS"


# ENC-TSK-U43: a second writable repo on a project must not stop the desk for tasks that name no repo.


def _entry(repo, write=True):
    return {"repo": repo, "read_class": "readable", "write": write, "merge_mark": "io_word"}


def _resolved(main, *entries, project="acme", **task_over):
    """(status, code, the repo the desk called GitHub for, the projects whose record was read) for one pr_open."""
    env = Env(task=task(**task_over), registry=code_repos.build_registry([
        {"project_id": project, "code_repos": list(entries)}, {"project_id": "other", "code_repos": [_entry("org/other")]}]))
    asked = []

    def main_repo(project_id):
        asked.append(project_id)
        if isinstance(main, Exception):
            raise main
        return main

    deps = dataclasses.replace(env.deps(lease_repos=NO_LEASE), main_repo=main_repo)
    st, out = dw.run("pr_open", deps, project, TASK, body())
    repos = {"/".join(c[1].split("/")[2:4]) for c in env.calls}
    assert len(repos) <= 1
    return st, out.get("code"), (repos.pop() if repos else None), asked


@pytest.mark.parametrize("main", ["https://github.com/org/app", "org/app", "https://github.com/Org/App.git"])
def test_several_writable_repos_use_the_one_the_project_record_names(main):
    st, _, repo, asked = _resolved(main, _entry("org/zeta"), _entry("org/app"))
    assert st in (200, 201) and repo == "org/app" and asked == ["acme"]


@pytest.mark.parametrize("main", ["", None, "not a repo", "org/unlisted", "org/other"])
def test_several_writable_repos_stay_ambiguous_without_a_clear_main_one(main):
    """No repo field, one that is no owner/name, one no project lists, one another project owns."""
    st, code_, repo, _ = _resolved(main, _entry("org/zeta"), _entry("org/app"))
    assert (st, code_, repo) == (422, "REPO_AMBIGUOUS", None)


def test_a_main_repo_that_is_not_writable_is_never_used():
    st, code_, repo, _ = _resolved("org/main", _entry("org/main", write=False), _entry("org/a"), _entry("org/b"))
    assert (st, code_, repo) == (422, "REPO_AMBIGUOUS", None)


def test_the_tasks_own_repo_still_wins_and_one_writable_repo_needs_no_main_one():
    st, _, repo, asked = _resolved("org/app", _entry("org/app"), _entry("org/zeta"), github_repo="org/zeta")
    assert st in (200, 201) and repo == "org/zeta" and asked == []
    st, _, repo, asked = _resolved("org/app", _entry("org/app", write=False), _entry("org/zeta"))
    assert st in (200, 201) and repo == "org/zeta" and asked == []


def test_an_unread_project_record_is_said_so_and_nothing_is_guessed():
    st, code_, repo, _ = _resolved(RuntimeError("AccessDenied"), _entry("org/app"), _entry("org/zeta"))
    assert (st, code_, repo) == (503, "REGISTRY_UNAVAILABLE", None)


def test_the_route_reads_the_repo_field_of_the_one_project_record():
    spec = importlib.util.spec_from_file_location("checkout_lf_u43_wiring", os.path.join(HERE, "lambda_function.py"))
    lf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lf)
    reads = []

    class Table:
        item = {"repo": {"S": "https://github.com/org/app"}}

        def get_item(self, **kw):
            reads.append(kw)
            return {"Item": self.item} if self.item is not None else {}

    lf._ddb = Table()
    main_repo = lf._desk_deps().main_repo
    assert main_repo("acme") == "https://github.com/org/app"
    assert [r["Key"] for r in reads] == [{"project_id": {"S": "acme"}}] and reads[0]["TableName"] == lf.PROJECTS_TABLE
    Table.item = {}  # a record with no repo field, and no record: neither asks a parent or a child
    assert main_repo("acme") == ""
    Table.item = None
    assert main_repo("acme") == "" and len(reads) == 3


def test_the_lease_is_asked_for_only_on_the_repos_that_need_it():
    env = Env(task=task(github_repo="NX-2021-L/finance"), lease_body={"allowed": False}, default_branch="main")
    st, out = dw.run("pr_open", env.deps(lease_repos=frozenset({REPO.lower()})), PROJECT, TASK, body())
    assert st == 200  # finance needs no lease
    st, out = call("pr_close", Env(task=task(status="pr"), lease_body={"allowed": False, "reason": "no_lease", "lease": None}))
    assert st == 403 and out["code"] == "WRITE_VERB_NOT_ALLOWED" and "delivery lease" in out["message"].lower()


# ---------------------------------------------------------------------------- merge


def merge_env(**over):
    base = dict(task=task(status="pr"), lease_body={"allowed": True, "reason": "ok", "lease": {"repo": REPO, "session_id": SES, "merge_when_green": True}})
    base.update(over)
    return Env(**base)


def test_merge_is_a_merge_commit_pinned_to_the_head_that_was_checked():
    env = merge_env()
    st, out = call("pr_merge", env)
    assert st == 200 and out["merged"] and out["merge_sha"] == "e" * 40 and out["branch_kept"] is True
    put = [c for c in env.calls if c[0] == "PUT"][0]
    assert put[1].endswith("/pulls/7/merge") and put[3] == {"merge_method": "merge", "sha": SHA}
    assert not any(c[0] == "DELETE" for c in env.calls)  # the branch is kept
    assert env.advances == []  # the merge verb does not advance the task


def test_merge_is_refused_while_a_run_is_failing_or_unfinished_and_counts_only_the_newest_per_workflow():
    st, out = call("pr_merge", merge_env(runs=[Env.run(1, "CI", "push", "completed", "failure")]))
    assert st == 409 and out["code"] == "CHECKS_NOT_GREEN" and "ended failure" in out["message"]
    st, out = call("pr_merge", merge_env(runs=[Env.run(1, "CI", "push", "in_progress", None)]))
    assert st == 409 and out["code"] == "CHECKS_NOT_GREEN" and "in_progress" in out["message"]
    for verdict in ("cancelled", "timed_out", "action_required", "startup_failure", "stale"):
        st, out = call("pr_merge", merge_env(runs=[Env.run(1, "CI", "push", "completed", verdict)]))
        assert st == 409 and out["code"] == "CHECKS_NOT_GREEN", verdict
    # an old failure that a re-run replaced is not a failure; a newer failure after a green one is
    ok = [Env.run(1, "CI", "push", "completed", "failure", wf=5, number=1), Env.run(2, "CI", "push", "completed", "success", wf=5, number=2)]
    assert call("pr_merge", merge_env(runs=ok))[0] == 200
    bad = [Env.run(1, "CI", "push", "completed", "success", wf=5, number=1), Env.run(2, "CI", "push", "completed", "failure", wf=5, number=2)]
    assert call("pr_merge", merge_env(runs=bad))[0] == 409
    # the same workflow on two events is two groups
    two = [Env.run(1, "CI", "push", "completed", "success", wf=5, number=1), Env.run(2, "CI", "pull_request", "completed", "failure", wf=5, number=2)]
    assert call("pr_merge", merge_env(runs=two))[0] == 409
    for runs, total in (([], None), ([Env.run(1, "CI", "push", "completed", "success")], 3)):  # none, or an incomplete listing
        st, out = call("pr_merge", merge_env(runs=runs, runs_total=total))
        assert st == 409 and out["code"] == "CHECKS_NOT_GREEN", (runs, total)
    for conclusion in ("success", "neutral", "skipped"):
        assert call("pr_merge", merge_env(runs=[Env.run(1, "CI", "push", "completed", conclusion)]))[0] == 200


def test_merge_when_the_head_moves_after_the_check_nothing_merges():
    st, out = call("pr_merge", merge_env(merge_status=409, merge_data={"message": "Head branch was modified. Review and try the merge again."}))
    assert st == 409 and out["code"] == "HEAD_MOVED" and SHA[:12] in out["message"]
    st, out = call("pr_merge", merge_env(merge_status=405, merge_data={"message": "Required status check is expected."}))
    assert st == 409 and out["code"] == "NOT_MERGEABLE" and "Required status check" in out["message"]


def test_merge_of_a_pr_that_changes_a_workflow_file_is_named_for_a_human():
    # live probe 2026-12-23: with this scope GitHub answers a workflow write with a plain 403
    # "Resource not accessible by integration", so the verb looks at the pull request's files to tell it apart.
    msg = "Resource not accessible by integration"
    files = [{"filename": "backend/x.py"}, {"filename": ".github/workflows/ci.yml"}]
    env = merge_env(merge_status=403, merge_data={"message": msg}, pr_files=files)
    st, out = call("pr_merge", env)
    # ENC-TSK-U03: the files are read BEFORE the merge, so a merge without io's word is refused without a PUT
    assert st == 409 and out["code"] == "WORKFLOW_CHANGE_NEEDS_HUMAN" and "io_word true with head_sha" in out["message"]
    assert not [c for c in env.calls if c[0] == "PUT"]
    env = Env(task=task(status="pr"), update_status=403, update_data={"message": msg}, pr_files=files)
    st, out = call("pr_update_branch", env)
    assert st == 409 and out["code"] == "WORKFLOW_CHANGE_NEEDS_HUMAN"
    # GitHub's own wording is recognised too
    text = "refusing to allow a GitHub App to create or update workflow `.github/workflows/ci.yml` without `workflows` permission"
    st, out = call("pr_merge", merge_env(merge_status=422, merge_data={"message": text}, pr_files=files))
    assert st == 409 and out["code"] == "WORKFLOW_CHANGE_NEEDS_HUMAN"
    # the same 403 on a pull request that touches no workflow file is not blamed on workflows
    st, out = call("pr_merge", merge_env(merge_status=403, merge_data={"message": msg}, pr_files=[{"filename": "backend/x.py"}]))
    assert st == 502 and out["code"] == "UPSTREAM_GITHUB"
    # the files are read with the read scope only
    reads = [c for c in env.calls if "/files" in c[1]]
    assert reads and all(c[2] == dw.READ_PERMISSIONS for c in reads)


def test_merge_on_a_repo_marked_io_word_needs_the_lease_to_say_merge_when_green():
    for lease in ({"merge_when_green": False}, {}, {"merge_when_green": "true"}):
        st, out = call("pr_merge", merge_env(lease_body={"allowed": True, "reason": "ok", "lease": dict(lease, session_id=SES)}))
        assert st == 403 and out["code"] == "MERGE_NEEDS_IO_WORD" and "merge_when_green" in out["message"], lease
    # a repo marked io's word that needs no lease for the other verbs still needs one for merge
    env = merge_env(lease_body={"allowed": False, "reason": "no_lease", "lease": None})
    st, out = dw.run("pr_merge", env.deps(lease_repos=NO_LEASE), PROJECT, TASK, body())
    assert st == 403 and out["code"] == "MERGE_NEEDS_IO_WORD"
    # io marked it when green: no lease word is needed, and the lease route is not even read
    fin = merge_env(task=task(status="pr", github_repo="NX-2021-L/finance"), lease_exc=RuntimeError("down"), default_branch="main")
    fin.pr = dict(fin.pr, base={"ref": "main", "repo": {"full_name": "NX-2021-L/finance", "default_branch": "main"}})
    st, out = dw.run("pr_merge", fin.deps(lease_repos=NO_LEASE), PROJECT, TASK, body())
    assert st == 200


def test_merge_never_covers_a_production_base_even_with_the_lease_word():
    env = merge_env()
    env.pr = dict(env.pr, base={"ref": "main", "repo": {"full_name": REPO, "default_branch": "main"}})
    st, out = call("pr_merge", env)
    assert st == 403 and out["code"] == "PRODUCTION_IS_IOS"
    assert not any(c[0] == "PUT" for c in env.calls)
    st, out = call("pr_update_branch", Env(task=task(status="pr"), pr=env.pr))
    assert st == 403 and out["code"] == "PRODUCTION_IS_IOS"


def test_merge_acts_only_on_the_tasks_own_pull_request():
    env = merge_env()
    env.pr = dict(env.pr, body="a different task's body " + "CCI-" + "0" * 32)
    st, out = call("pr_merge", env)
    assert st == 403 and out["code"] == "PR_NOT_THIS_TASKS" and not any(c[0] == "PUT" for c in env.calls)
    st, out = call("pr_merge", merge_env(pr=dict(Env().pr, state="closed")))
    assert st == 409 and out["code"] == "NOT_MERGEABLE"
    st, out = call("pr_merge", merge_env(pr=dict(Env().pr, draft=True)))
    assert st == 409 and out["code"] == "NOT_MERGEABLE"
    st, out = call("pr_merge", merge_env(), pr_number="7")
    assert st == 400 and out["code"] == "INVALID_INPUT"


def test_update_branch_pins_the_head_it_read():
    env = Env(task=task(status="pr"))
    st, out = call("pr_update_branch", env)
    assert st == 200 and out["updated"] is True
    put = [c for c in env.calls if c[0] == "PUT"][0]
    assert put[1].endswith("/pulls/7/update-branch") and put[3] == {"expected_head_sha": SHA}


# ---------------------------------------------------------------------------- D-28 and the token


def test_an_excluded_but_writable_repo_keeps_the_desk_and_shows_no_text():
    env = Env(task=task(github_repo="NX-2021-L/nana", status="pr"), default_branch="main")
    env.pr = dict(env.pr, title="a private title", body=f"a private body {CCI}", base={"ref": "main", "repo": {"full_name": "NX-2021-L/nana", "default_branch": "main"}})
    env.runs = [Env.run(1, "private-name-workflow", "push", "completed", "success")]
    st, out = dw.run("pr_merge", env.deps(lease_repos=NO_LEASE), PROJECT, TASK, body())
    assert st == 200
    text = json.dumps(out)
    assert "private title" not in text and "private body" not in text


def test_the_token_for_every_call_is_one_of_two_scopes_and_never_holds_workflows():
    seen = []
    for verb, env in (("pr_open", Env()), ("pr_merge", merge_env()), ("pr_update_branch", Env(task=task(status="pr")))):
        call(verb, env)
        seen.extend(env.calls)
    scopes = {tuple(sorted(c[2].items())) for c in seen}
    assert scopes == {
        tuple(sorted(dw.WRITE_PERMISSIONS.items())),
        tuple(sorted(dw.READ_PERMISSIONS.items())),
    }
    assert dw.WRITE_PERMISSIONS == {"pull_requests": "write", "contents": "write"}
    assert dw.READ_PERMISSIONS == {"pull_requests": "read", "actions": "read"}
    for _method, _path, perms, _body in seen:
        assert "workflows" not in perms and "administration" not in perms and "issues" not in perms
    # reads of runs never use the write scope; writes never use actions
    for method, path, perms, _b in seen:
        if "/actions/runs" in path:
            assert perms == dw.READ_PERMISSIONS
        if method in ("POST", "PUT"):
            assert perms == dw.WRITE_PERMISSIONS


def test_the_real_wiring_mints_per_repo_and_passes_the_scope_to_the_shared_mint():
    spec = importlib.util.spec_from_file_location("checkout_lf_t66_wiring", os.path.join(HERE, "lambda_function.py"))
    lf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lf)
    captured = {}

    def fake(config, method, path, **kw):
        captured.update(method=method, path=path, **kw)
        return 200, {}

    lf._shared_github_request = fake
    lf._desk_gh("PUT", f"/repos/{REPO}/pulls/7/merge", dict(dw.WRITE_PERMISSIONS), {"merge_method": "merge"})
    assert captured["scope"] == {"repositories": ["enceladus"], "permissions": {"pull_requests": "write", "contents": "write"}}
    assert captured["repo"] == REPO and captured["method"] == "PUT"
    with pytest.raises(dw.DeskWriteError):
        lf._desk_gh("GET", "/user", dict(dw.READ_PERMISSIONS), None)  # a call that names no repo


def test_the_new_routes_are_declared_in_both_templates_and_the_two_env_vars_in_compute():
    root = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
    for name in ("03-api.yaml", "03-api-import-escalation-authorizer-p01.yaml"):
        text = open(os.path.join(root, "infrastructure", "cloudformation", name)).read()
        for verb in ("pr_open", "pr_merge", "pr_update_branch"):
            for method in ("POST", "OPTIONS"):
                assert f"RouteKey: {method} /api/v1/checkout/{{project}}/task/{{taskId}}/{verb}\n" in text, (name, method, verb)
    compute = open(os.path.join(root, "infrastructure", "cloudformation", "02-compute.yaml")).read()
    fn = compute[compute.index("\n  CheckoutServiceFunction:"):]
    fn = fn[: fn.index("\n  CheckoutServiceRoleAgentSessionsGammaAccess")]
    assert "DELIVERY_LEASE_REPOS: NX-2021-L/enceladus" in fn and "DELIVERY_LEASE_API_BASE:" in fn
    assert "GITHUB_" in fn  # the function already carried the App values; nothing GitHub-shaped was added
    assert "WORKFLOWS" not in fn.upper().replace("WORKFLOW_", "")


def test_vendored_modules_are_declared():
    extras = open(os.path.join(HERE, ".build_extras")).read()
    lines = [ln for ln in extras.splitlines() if ln and not ln.startswith("#")]
    assert lines == [
        "backend/lambda/shared_layer/python/enceladus_shared/code_repos.py",
        "backend/lambda/github_integration/desk_reads.py",
        "backend/lambda/coordination_api/cookie_write_guard.py",  # ENC-TSK-U19
        "backend/lambda/coordination_api/component_ownership.py",  # ENC-TSK-U27
    ]
    root = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
    for ln in lines:
        assert os.path.exists(os.path.join(root, ln)), ln


def test_production_gets_one_update_item_grant_on_agent_sessions_and_nothing_else():
    """ENC-ISS-706: the heartbeat touch needs dynamodb:UpdateItem on agent-sessions in production."""
    import yaml

    class Loader(yaml.SafeLoader):
        pass

    def tag(loader, suffix, node):
        if isinstance(node, yaml.ScalarNode):
            return {suffix: loader.construct_scalar(node)}
        if isinstance(node, yaml.SequenceNode):
            return {suffix: loader.construct_sequence(node)}
        return {suffix: loader.construct_mapping(node)}

    Loader.add_multi_constructor("!", tag)
    root = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
    template = yaml.load(open(os.path.join(root, "infrastructure", "cloudformation", "02-compute.yaml")), Loader=Loader)
    res = template["Resources"]["CheckoutServiceRoleAgentSessionsTouch"]
    assert res["Type"] == "AWS::IAM::Policy" and res["Condition"] == "IsProduction"
    props = res["Properties"]
    assert props["PolicyName"] == "AgentSessionsTouchCfn"
    sibling = template["Resources"]["CheckoutServiceRoleInvokeTrackerLive"]["Properties"]["PolicyName"]
    gamma = template["Resources"]["CheckoutServiceRoleAgentSessionsGammaAccess"]["Properties"]["PolicyName"]
    assert props["PolicyName"] not in (sibling, gamma)  # its own distinct name
    statements = props["PolicyDocument"]["Statement"]
    assert len(statements) == 1
    st = statements[0]
    assert st["Effect"] == "Allow" and st["Action"] == ["dynamodb:UpdateItem"]  # one action; no Get, Query, Scan or index
    assert st["Resource"] == {"Sub": "arn:aws:dynamodb:${AWS::Region}:${AWS::AccountId}:table/agent-sessions${EnvironmentSuffix}"}
    assert "Condition" not in st  # no dynamodb:Attributes condition: not provable without a live write
    # the gamma statement is untouched
    assert template["Resources"]["CheckoutServiceRoleAgentSessionsGammaAccess"]["Condition"] == "IsGamma"
    # and the code's only write to that table is the touch, which sets two attributes
    src = open(os.path.join(HERE, "lambda_function.py")).read()
    assert src.count("_ddb.update_item(") == 1 and 'SET last_activity_at = :now, updated_at = :now' in src


# ---------------------------------------------------------------------------- review of PR 2053, change 1: fail closed


@pytest.mark.parametrize("verb", sorted(dw.VERBS))
@pytest.mark.parametrize("which", ["DELIVERY_LEASE_REPOS", "DELIVERY_LEASE_API_BASE"])
@pytest.mark.parametrize("empty", ["", "   ", None])
def test_an_unconfigured_desk_answers_503_before_any_other_call(verb, which, empty):
    """Gen2 ships the code before the compute stack sets the two variables; until then nothing is done."""
    env = Env(task=task(status="pr"))
    kwargs = {}
    if which == "DELIVERY_LEASE_REPOS":
        kwargs["lease_repos"] = frozenset()
    else:
        kwargs["lease_api_base"] = empty if empty is not None else ""
        if empty is None:
            kwargs["lease_api_base"] = ""
    claims = []
    env.strict_claim = lambda sid, sci: claims.append(sid)
    st, out = dw.run(verb, env.deps(**kwargs), PROJECT, TASK, body())
    assert st == 503 and out["code"] == "DESK_NOT_CONFIGURED" and which in out["missing"], (st, out)
    assert env.calls == [] and env.advances == [] and claims == []  # no GitHub call, no advance, not even the claim check


def test_both_variables_missing_names_both():
    env = Env()
    st, out = dw.run("pr_open", env.deps(lease_repos=frozenset(), lease_api_base=""), PROJECT, TASK, body())
    assert st == 503 and out["missing"] == ["DELIVERY_LEASE_REPOS", "DELIVERY_LEASE_API_BASE"] and env.calls == []


def test_the_api_base_has_no_fallback_to_the_production_default_of_the_coordination_base():
    src = open(os.path.join(HERE, "lambda_function.py")).read()
    line = [l for l in src.splitlines() if l.startswith("DELIVERY_LEASE_API_BASE = ")]
    assert len(line) == 1 and "COORDINATION_API_BASE" not in line[0]
    spec = importlib.util.spec_from_file_location("checkout_lf_unconfigured", os.path.join(HERE, "lambda_function.py"))
    saved = {k: os.environ.pop(k, None) for k in ("DELIVERY_LEASE_API_BASE", "DELIVERY_LEASE_REPOS")}
    try:
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
        assert mod.DELIVERY_LEASE_API_BASE == "" and mod.DELIVERY_LEASE_REPOS == frozenset()
        # and the real route answers 503 for it, with no GitHub call
        resp = mod._handle_desk_write("pr_open", PROJECT, TASK, body())
        assert resp["statusCode"] == 503 and json.loads(resp["body"])["error_envelope"]["code"] == "DESK_NOT_CONFIGURED"
    finally:
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v


# ---------------------------------------------------------------------------- review of PR 2053, change 2: no working branch


def _plain_pr_env(repo, project, base="main", **over):
    env = merge_env(task=task(status="pr", github_repo=repo, deploy_target="prod"), default_branch="main", **over)
    env.pr = dict(env.pr, base={"ref": base, "repo": {"full_name": repo, "default_branch": "main"}})
    return env


@pytest.mark.parametrize("repo", ["NX-2021-L/plain", "NX-2021-L/samebranch"])
def test_merge_into_the_default_branch_of_an_io_word_repo_with_no_separate_working_branch_is_production(repo):
    # even with a live lease that says merge_when_green: true, and even with green checks
    env = _plain_pr_env(repo, "plain")
    lease_calls = []
    env.lease = lambda r, sid: lease_calls.append(r) or env.lease_body
    st, out = dw.run("pr_merge", env.deps(lease_repos=NO_LEASE | {repo.lower()}), PROJECT, TASK, body())
    assert st == 403 and out["code"] == "PRODUCTION_IS_IOS", (st, out)
    assert not [c for c in env.calls if c[0] == "PUT"]  # nothing was merged


@pytest.mark.parametrize("repo", ["NX-2021-L/plain", "NX-2021-L/samebranch"])
def test_open_and_update_branch_stay_allowed_on_those_repos(repo):
    env = _plain_pr_env(repo, "plain")
    st, out = dw.run("pr_update_branch", env.deps(lease_repos=NO_LEASE | {repo.lower()}), PROJECT, TASK, body())
    assert st == 200 and out["updated"] is True
    env = Env(task=task(status="committed", github_repo=repo, deploy_target="prod"), default_branch="main")
    st, out = dw.run("pr_open", env.deps(lease_repos=NO_LEASE | {repo.lower()}), PROJECT, TASK, body())
    assert st == 200 and out["created"] is True


def test_a_when_green_mark_set_by_io_does_allow_the_merge_into_the_default_branch():
    reg = code_repos.build_registry([
        {"project_id": "plain", "code_repos": [{"repo": "NX-2021-L/plain", "read_class": "readable", "write": True, "merge_mark": "when_green"}]},
        {"project_id": "samebranch", "code_repos": [{"repo": "NX-2021-L/samebranch", "read_class": "readable", "write": True, "default_ref": "main", "merge_mark": "when_green"}]},
    ])
    for repo in ("NX-2021-L/plain", "NX-2021-L/samebranch"):
        env = _plain_pr_env(repo, "plain", registry=reg)
        st, out = dw.run("pr_merge", env.deps(lease_repos=NO_LEASE), PROJECT, TASK, body())
        assert st == 200 and out["merged"] is True, (repo, st, out)


def test_a_merge_into_a_non_default_branch_of_those_repos_is_not_refused_as_production():
    env = _plain_pr_env("NX-2021-L/plain", "plain", base="release-x")
    st, out = dw.run("pr_merge", env.deps(lease_repos=NO_LEASE), PROJECT, TASK, body())
    # not production: the io-word mark is met by the lease word the fake lease carries, so it merges
    assert st == 200 and out["merged"] is True


def test_enceladus_keeps_both_refusals_the_split_branch_and_the_old_rule():
    env = merge_env()
    env.pr = dict(env.pr, base={"ref": "main", "repo": {"full_name": REPO, "default_branch": "main"}})
    st, out = call("pr_merge", env)
    assert st == 403 and out["code"] == "PRODUCTION_IS_IOS"
    st, out = call("pr_merge", merge_env())  # base v4/main: allowed with the lease word
    assert st == 200


# ---------------------------------------------------------------------------- review of PR 2053, change 3: owning project shown


def test_a_task_override_naming_another_projects_repo_shows_the_owning_project():
    env = Env(task=task(status="committed", github_repo="NX-2021-L/finance", deploy_target="prod"), default_branch="main")
    st, out = dw.run("pr_open", env.deps(lease_repos=NO_LEASE), PROJECT, TASK, body())
    assert st == 200 and out["repo_project_id"] == "finance" and out["repo"] == "NX-2021-L/finance"
    env = _plain_pr_env("NX-2021-L/finance", "finance")
    st, out = dw.run("pr_merge", env.deps(lease_repos=NO_LEASE), PROJECT, TASK, body())
    assert st == 200 and out["repo_project_id"] == "finance"
    env = _plain_pr_env("NX-2021-L/finance", "finance")
    st, out = dw.run("pr_update_branch", env.deps(lease_repos=NO_LEASE), PROJECT, TASK, body())
    assert st == 200 and out["repo_project_id"] == "finance"


def test_a_repo_of_the_tasks_own_project_shows_no_owning_project():
    st, out = call("pr_open", Env())
    assert st == 200 and "repo_project_id" not in out


# ---------------------------------------------------------------------------- ENC-TSK-T66-0I: reads that fail are typed refusals


class _Denied(Exception):
    """Stands for botocore's ClientError AccessDeniedException: carries text a refusal must never repeat."""


SECRET_TEXT = "arn:aws:dynamodb:us-west-2:111122223333:table/projects ... dynamodb:Scan"


@pytest.mark.parametrize("verb", sorted(dw.VERBS))
@pytest.mark.parametrize("which,code", [("registry_exc", "REGISTRY_UNAVAILABLE"), ("task_exc", "TRACKER_UNAVAILABLE"), ("claim_exc", "CLAIM_CHECK_UNAVAILABLE")])
def test_a_failed_read_is_a_typed_503_before_any_github_call(verb, which, code):
    env = Env(task=task(status="pr"), **{which: _Denied(SECRET_TEXT)})
    st, out = dw.run(verb, env.deps(), PROJECT, TASK, body())
    assert st == 503 and out["success"] is False and out["code"] == code, (st, out)
    assert "nothing was done" in out["message"]
    assert out["error_type"] == "_Denied" and SECRET_TEXT not in json.dumps(out)  # the exception's text is not echoed
    assert env.calls == [] and env.advances == []


def test_the_registry_message_is_the_one_the_coordination_session_asked_for():
    st, out = dw.run("pr_open", Env(registry_exc=_Denied("x")).deps(), PROJECT, TASK, body())
    assert out["message"] == "the repo registry could not be read; nothing was done"


def test_a_refusal_that_is_already_typed_passes_through_unchanged():
    env = Env(claim_exc=dw.DeskWriteError(403, "SCI_REQUIRED", "a valid Session Claim ID is required"))
    st, out = dw.run("pr_open", env.deps(), PROJECT, TASK, body())
    assert (st, out["code"]) == (403, "SCI_REQUIRED")


@pytest.mark.parametrize("verb", sorted(dw.VERBS))
def test_an_unexpected_error_after_the_checks_is_a_typed_500_that_says_the_write_may_have_happened(verb):
    env = Env(task=task(status="pr"))
    real = env.gh

    def boom(method, path, perms, body_):
        raise RuntimeError(SECRET_TEXT)

    env.gh = boom
    extra = {"label": "cost-approved", "io_word": True, "head_sha": SHA} if verb == "pr_label" else {}  # ENC-TSK-U07: the label verb is always on io's word
    st, out = dw.run(verb, env.deps(), PROJECT, TASK, body(**extra))
    assert st == 500 and out["code"] == "DESK_INTERNAL" and "may or may not have changed GitHub" in out["message"]
    assert SECRET_TEXT not in json.dumps(out) and out["error_type"] == "RuntimeError"
    env.gh = real


# ---------------------------------------------------------------------------- the template: table settings carry the suffix


def _compute_template():
    import yaml

    class Loader(yaml.SafeLoader):
        pass

    def tag(loader, suffix, node):
        if isinstance(node, yaml.ScalarNode):
            return {suffix: loader.construct_scalar(node)}
        if isinstance(node, yaml.SequenceNode):
            return {suffix: loader.construct_sequence(node)}
        return {suffix: loader.construct_mapping(node)}

    Loader.add_multi_constructor("!", tag)
    root = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
    with open(os.path.join(root, "infrastructure", "cloudformation", "02-compute.yaml")) as f:
        return yaml.load(f, Loader=Loader)


def test_every_table_setting_of_the_checkout_function_carries_the_environment_suffix():
    """ENC-TSK-T66-0I: PROJECTS_TABLE was unset, the code default is production's table, and gamma read it."""
    variables = _compute_template()["Resources"]["CheckoutServiceFunction"]["Properties"]["Environment"]["Variables"]
    tables = {k: v for k, v in variables.items() if k.endswith("_TABLE")}
    assert tables, "no table settings found: the test would pass for the wrong reason"
    for name, value in tables.items():
        assert isinstance(value, dict) and "Sub" in value and "${EnvironmentSuffix}" in value["Sub"], (name, value)


def test_the_tables_the_desk_reads_are_set_explicitly_never_left_to_the_code_default():
    variables = _compute_template()["Resources"]["CheckoutServiceFunction"]["Properties"]["Environment"]["Variables"]
    for needed in ("PROJECTS_TABLE", "AGENT_SESSIONS_TABLE", "CHECKOUT_TOKENS_TABLE"):
        assert needed in variables, f"{needed} falls back to the production default in the code"
    assert variables["PROJECTS_TABLE"] == {"Sub": "projects${EnvironmentSuffix}"}  # production resolves to \"projects\"


def test_every_table_the_code_reads_from_a_setting_has_that_setting_in_the_template():
    """ENC-TSK-U27-0N: the two tests above cannot see an absent setting. This one starts from the code: every
    `os.environ.get("..._TABLE", ...)` of the function's own modules needs a suffixed setting, or gamma silently
    asks for production's table.

    COMPONENTS_TABLE is the one known gap and stays open on purpose. With it, gamma's older component gates would
    refuse every checkout that names one of 27 incomplete gamma rows (ENC-ISS-947, decided in ENC-TSK-T66-0U).
    Whoever closes that issue sets the variable and takes the name out of `left_open`.
    """
    left_open = {"COMPONENTS_TABLE"}
    names = set()
    for name in sorted(os.listdir(HERE)):
        if name.endswith(".py") and not name.startswith("test_"):
            with open(os.path.join(HERE, name)) as f:
                names |= set(re.findall(r"""environ(?:\.get\(|\[)\s*["']([A-Z0-9_]*_TABLE)["']""", f.read()))
    assert {"PROJECTS_TABLE", "COMPONENTS_TABLE"} <= names, names  # the search itself works
    variables = _compute_template()["Resources"]["CheckoutServiceFunction"]["Properties"]["Environment"]["Variables"]
    for name in sorted(names - left_open):
        value = variables.get(name)
        assert value, f"{name} is read by the code but not set: gamma would ask for production's table"
        assert "${EnvironmentSuffix}" in value["Sub"], (name, value)


def test_the_older_component_gates_stay_without_a_table_setting_until_enc_iss_947_is_closed():
    """The scope check has SCOPE_REGISTRY_TABLE; COMPONENTS_TABLE, which the older gates read, is not set.

    Why: 27 rows of component-registry-gamma have no required_transition_type (ENC-ISS-947). A gate that can read
    them refuses every checkout and advance that names one. Fill the rows first, then set the variable.
    """
    variables = _compute_template()["Resources"]["CheckoutServiceFunction"]["Properties"]["Environment"]["Variables"]
    assert "SCOPE_REGISTRY_TABLE" in variables
    assert "COMPONENTS_TABLE" not in variables, "ENC-ISS-947 comes first: see the docstring"


def test_the_new_read_right_does_not_wake_an_older_gate_on_gamma():
    """The older gates ask for the unsuffixed table. No statement that this template gives gamma's checkout role
    reaches it, not through a wildcard either, so they stay denied exactly as before."""
    from fnmatch import fnmatchcase

    def on_gamma(value):
        text = value["Sub"] if isinstance(value, dict) and "Sub" in value else json.dumps(value) if isinstance(value, dict) else value
        for name, real in (("${EnvironmentSuffix}", "-gamma"), ("${AWS::Region}", "us-west-2"), ("${AWS::AccountId}", "111122223333")):
            text = text.replace(name, real)
        return text

    asked = "arn:aws:dynamodb:us-west-2:111122223333:table/component-registry"  # the code default of COMPONENTS_TABLE
    seen = []
    for name, res in _compute_template()["Resources"].items():
        if res.get("Type") not in ("AWS::IAM::Policy", "AWS::IAM::ManagedPolicy") or res.get("Condition") == "IsProduction":
            continue
        props = res["Properties"]
        if "enceladus-checkout-service-role-gamma" not in [on_gamma(r) for r in props.get("Roles") or []]:
            continue
        for st in props["PolicyDocument"]["Statement"]:
            resources = st["Resource"] if isinstance(st["Resource"], list) else [st["Resource"]]
            seen += [(name, on_gamma(r)) for r in resources]
    assert ("CheckoutServiceRoleAgentSessionsGammaAccess", asked + "-gamma") in seen  # the search sees the new right
    assert [x for x in seen if fnmatchcase(asked, x[1])] == []


def test_the_scope_check_has_its_own_table_setting_and_gamma_may_read_it_by_key_only():
    resources = _compute_template()["Resources"]
    variables = resources["CheckoutServiceFunction"]["Properties"]["Environment"]["Variables"]
    assert variables["SCOPE_REGISTRY_TABLE"] == {"Sub": "component-registry${EnvironmentSuffix}"}
    gamma = resources["CheckoutServiceRoleAgentSessionsGammaAccess"]
    assert gamma["Condition"] == "IsGamma"
    st = [x for x in gamma["Properties"]["PolicyDocument"]["Statement"] if "component-registry" in json.dumps(x["Resource"])]
    assert len(st) == 1 and st[0]["Effect"] == "Allow" and st[0]["Action"] == ["dynamodb:GetItem"]
    assert st[0]["Resource"] == {
        "Sub": "arn:aws:dynamodb:${AWS::Region}:${AWS::AccountId}:table/component-registry${EnvironmentSuffix}"}


def test_gamma_reads_its_own_projects_table_and_nothing_wider_and_production_gains_no_iam():
    resources = _compute_template()["Resources"]
    gamma = resources["CheckoutServiceRoleAgentSessionsGammaAccess"]
    assert gamma["Condition"] == "IsGamma"
    stmt = [x for x in gamma["Properties"]["PolicyDocument"]["Statement"] if x["Sid"] == "ProjectsGammaRead"]
    assert len(stmt) == 1
    st = stmt[0]
    assert st["Effect"] == "Allow" and sorted(st["Action"]) == ["dynamodb:GetItem", "dynamodb:Scan"]
    assert st["Resource"] == {"Sub": "arn:aws:dynamodb:${AWS::Region}:${AWS::AccountId}:table/projects${EnvironmentSuffix}"}  # base table, no /index
    # no production IAM change: the IsProduction policies on the checkout role are exactly the two that already existed
    prod = sorted(k for k, v in resources.items() if v.get("Type") == "AWS::IAM::Policy" and v.get("Condition") == "IsProduction"
                  and "enceladus-checkout-service-role" in json.dumps(v["Properties"]["Roles"]))
    assert prod == ["CheckoutServiceRoleAgentSessionsTouch", "CheckoutServiceRoleInvokeTrackerLive"]
