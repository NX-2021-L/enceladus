"""ENC-TSK-T66-0R (lane B): the Actions run desk writes: run_rerun, run_start, run_dispatch.

Nothing here touches the network or AWS: the tracker, the registry, the lease route, GitHub and the audit log are
fakes and every value is synthetic. Covers the happy path of each verb, every refusal, the audit line before the
write, the one actions:write token, no blind retry, and the proof that no path anywhere calls an Environment approval.
"""
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))

import desk_runs as dr  # noqa: E402
import desk_writes as dw  # noqa: E402
from enceladus_shared import code_repos  # noqa: E402

SES = "ENC-SES-TST"
SCI = "SCI-" + "a" * 32
PROJECT = "enceladus"
TASK = "ENC-TSK-T66-0R"
REPO = "NX-2021-L/enceladus"
HEAD = "c" * 40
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
    {"project_id": "readonly", "code_repos": [{"repo": "NX-2021-L/ro", "read_class": "readable", "write": False}]},
])


def task(**over):
    t = {"task_id": TASK, "status": "in-progress", "deploy_target": "gamma", "active_agent_session": True, "active_agent_session_id": SES}
    t.update(over)
    return t


def run_obj(i=555, status="completed", conclusion="failure", branch="agent/x", event="push", prs=None, repo=REPO, sha=HEAD):
    return {"id": i, "name": "CI", "event": event, "status": status, "conclusion": conclusion, "run_attempt": 1,
            "head_sha": sha, "head_branch": branch, "html_url": f"https://github.example/run/{i}", "pull_requests": prs or [],
            "head_repository": {"full_name": repo}}


class Env:
    def __init__(self, **over):
        self.task = task()
        self.registry = REGISTRY
        self.claim_error = None
        self.task_exc = None
        self.registry_exc = None
        self.lease_body = {"allowed": True, "reason": "ok"}
        self.lease_exc = None
        self.default_branch = "main"
        self.tip = HEAD
        self.workflow_files = {}   # numeric id -> file name
        self.run = run_obj()
        self.run_status = 200
        self.post_status = 201
        self.post_data = {}
        self.post_exc = None
        self.dispatch_runs = [[], [{"id": 700, "name": "Deploy", "event": "workflow_dispatch", "status": "queued", "conclusion": None, "html_url": "u", "head_sha": HEAD}]]
        self.log_status = 200
        self.log_exc = None
        self.has_log = True
        self.calls = []   # (method, path, perms, body)
        self.log_lines = []
        self.events = []  # ordered: ("log", text) and ("gh", method, path)
        self._dispatch_reads = 0
        for k, v in over.items():
            setattr(self, k, v)

    def get_task(self, project_id, task_id):
        if self.task_exc:
            raise self.task_exc
        return (200, self.task) if self.task is not None else (404, {})

    def strict_claim(self, session_id, sci):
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
        self.events.append(("gh", method, path))
        if method == "GET" and re.match(r"^/repos/[^/]+/[^/]+$", path):
            return 200, {"default_branch": self.default_branch}
        m = re.match(r"^/repos/[^/]+/[^/]+/branches/(.+)$", path)
        if method == "GET" and m:
            return 200, {"name": m.group(1), "commit": {"sha": self.tip}}
        m = re.match(r"^/repos/[^/]+/[^/]+/actions/workflows/(\d+)$", path)
        if method == "GET" and m:
            name = self.workflow_files.get(m.group(1))
            return (200, {"id": int(m.group(1)), "path": f".github/workflows/{name}"}) if name else (404, {"message": "Not Found"})
        if method == "GET" and re.match(r"^/repos/[^/]+/[^/]+/actions/runs/\d+$", path):
            return self.run_status, (self.run if self.run_status == 200 else {"message": "Not Found"})
        if method == "GET" and "/actions/workflows/" in path and "/runs" in path:
            i = min(self._dispatch_reads, len(self.dispatch_runs) - 1)
            self._dispatch_reads += 1
            return 200, {"total_count": len(self.dispatch_runs[i]), "workflow_runs": self.dispatch_runs[i]}
        if method == "POST":
            if self.post_exc:
                raise self.post_exc
            return self.post_status, self.post_data
        return 500, {"message": f"unexpected {method} {path}"}

    def advance(self, project_id, task_id, body):
        return 200, {}

    def log(self, project_id, task_id, description, provider, governance_hash):
        if self.log_exc:
            raise self.log_exc
        self.events.append(("log", description))
        self.log_lines.append(description)
        return self.log_status, {}

    def deps(self, lease_repos=frozenset({REPO.lower()}), lease_api_base="https://coord.test/api/v1/coordination", with_log=True):
        return dw.Deps(self.get_task, self.strict_claim, self.load_registry, self.lease, self.gh, self.advance, lease_repos, lease_api_base,
                       log=self.log if with_log else None)

    def writes(self):
        return [c for c in self.calls if c[0] == "POST"]


def body(**over):
    b = {"provider": SES, "sci": SCI, "run_id": 555, "governance_hash": "h" * 64}
    b.update(over)
    return b


def call(verb, env, deps=None, **over):
    return dr.run(verb, deps or env.deps(), PROJECT, TASK, body(**over))


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(dr, "_sleep", lambda s: None)


# ---------------------------------------------------------------------------------------------------- rerun

def test_rerun_defaults_to_the_failed_jobs_with_one_actions_write_token_and_the_audit_line_first():
    env = Env()
    status, out = call("run_rerun", env)
    assert status == 200 and out["success"] and out["verb"] == "run_rerun" and out["failed_only"] is True and out["rerun_requested"] is True
    assert out["run"]["run_id"] == 555 and out["run"]["conclusion"] == "failure"
    posts = env.writes()
    assert len(posts) == 1 and posts[0][1] == f"/repos/{REPO}/actions/runs/555/rerun-failed-jobs"
    assert all(c[2] == {"actions": "write"} for c in env.calls)  # every call: one scope, actions write, nothing else
    kinds = [e[0] for e in env.events]
    assert kinds.index("log") < kinds.index("gh", 2)  # the audit line comes before the write
    assert [e for e in env.events if e[0] == "gh"][-1][1] == "POST" and env.events[-1][0] == "gh"
    assert len(env.log_lines) == 1 and env.log_lines[0].startswith("[INFO] [RUN-RERUN] session ENC-SES-TST on NX-2021-L/enceladus: re-run of run 555")


def test_rerun_all_jobs_when_failed_only_is_false():
    env = Env(run=run_obj(conclusion="success"))
    status, out = call("run_rerun", env, failed_only=False)
    assert status == 200 and out["failed_only"] is False
    assert env.writes()[0][1] == f"/repos/{REPO}/actions/runs/555/rerun"


def test_the_audit_line_holds_ids_only():
    env = Env()
    call("run_rerun", env, sci=SCI)
    line = env.log_lines[0]
    assert SCI not in line and "h" * 64 not in line and "ghs_" not in line and "http" not in line


def test_rerun_refuses_a_run_that_did_not_fail_when_failed_only_and_one_still_running():
    st, out = call("run_rerun", Env(run=run_obj(conclusion="success")))
    assert st == 409 and out["code"] == "NOT_RERUNNABLE" and "failed_only false" in out["message"]
    st, out = call("run_rerun", Env(run=run_obj(status="in_progress", conclusion=None)))
    assert st == 409 and out["code"] == "NOT_RERUNNABLE" and "in_progress" in out["message"]


def test_rerun_of_a_run_waiting_at_an_environment_gate_is_io_s():
    env = Env(run=run_obj(status="waiting", conclusion=None))
    st, out = call("run_rerun", env)
    assert st == 403 and out["code"] == "ENVIRONMENT_GATE_IS_IOS"
    assert "io" in out["message"] and "Environment" in out["message"] and "never approves" in out["message"]
    assert not env.writes() and not env.log_lines


def test_rerun_validates_run_id_and_failed_only_before_any_github_call():
    for bad in (0, -1, "abc", "", None, True, 1.5):
        env = Env()
        st, out = dr.run("run_rerun", env.deps(), PROJECT, TASK, {"provider": SES, "sci": SCI, "run_id": bad})
        assert st == 400 and out["code"] == "INVALID_INPUT", bad
        assert not env.calls
    env = Env()
    st, out = call("run_rerun", env, failed_only="yes")
    assert st == 400 and out["code"] == "INVALID_INPUT" and not env.calls


def test_rerun_of_an_unknown_run_is_not_found():
    st, out = call("run_rerun", Env(run_status=404))
    assert st == 404 and out["code"] == "NOT_FOUND" and "555" in out["message"]


# ---------------------------------------------------------------------------------------------------- start

def test_start_approves_a_run_held_as_action_required():
    env = Env(run=run_obj(status="completed", conclusion="action_required", branch="contrib/x", event="pull_request"))
    status, out = call("run_start", env)
    assert status == 200 and out["started"] is True and out["verb"] == "run_start"
    assert env.writes()[0][1] == f"/repos/{REPO}/actions/runs/555/approve"
    assert all(c[2] == {"actions": "write"} for c in env.calls)
    assert env.log_lines[0].startswith("[INFO] [RUN-START] session ENC-SES-TST")


def test_start_refuses_a_run_that_is_not_held():
    st, out = call("run_start", Env(run=run_obj(conclusion="failure")))
    assert st == 409 and out["code"] == "NOT_STARTABLE" and "action_required" in out["message"]


def test_start_refuses_a_run_waiting_at_an_environment_gate_and_says_it_is_io_s():
    env = Env(run=run_obj(status="waiting", conclusion=None))
    st, out = call("run_start", env)
    assert st == 403 and out["code"] == "ENVIRONMENT_GATE_IS_IOS"
    assert "io decides it on GitHub himself" in out["message"] and not env.writes()


# ---------------------------------------------------------------------------------------------------- dispatch

def test_dispatch_sends_ref_and_inputs_and_returns_the_run_it_started():
    env = Env()
    status, out = call("run_dispatch", env, run_id=None, workflow="deploy.yml", ref="v4/main", inputs={"target": "gamma", "dry": False, "n": 3})
    assert status == 200 and out["dispatched"] is True and out["workflow"] == "deploy.yml" and out["ref"] == "v4/main" and out["inputs_sent"] == 3
    assert out["run"]["run_id"] == 700 and "note" not in out
    post = env.writes()[0]
    assert post[1] == f"/repos/{REPO}/actions/workflows/deploy.yml/dispatches"
    assert post[3] == {"ref": "v4/main", "inputs": {"target": "gamma", "dry": "false", "n": "3"}}  # GitHub takes strings
    assert all(c[2] == {"actions": "write"} for c in env.calls)
    assert env.log_lines[0].startswith("[INFO] [RUN-DISPATCH] session ENC-SES-TST") and "3 input(s)" in env.log_lines[0]
    assert "gamma" not in env.log_lines[0]  # the audit line names the number of inputs, never their values


def test_dispatch_without_inputs_sends_only_the_ref_and_says_when_the_run_is_not_listed_yet():
    env = Env(dispatch_runs=[[]])
    status, out = call("run_dispatch", env, run_id=None, workflow="deploy.yml", ref="agent/x")
    assert status == 200 and out["dispatched"] is True and out["run"] is None and "Do not dispatch again" in out["note"]
    assert env.writes()[0][3] == {"ref": "agent/x"} and len(env.writes()) == 1  # found nothing: still one write, no second dispatch


def test_dispatch_finds_only_a_run_newer_than_the_ones_there_before():
    old = {"id": 600, "name": "Deploy", "event": "workflow_dispatch", "status": "completed", "conclusion": "success", "html_url": "u", "head_sha": HEAD}
    env = Env(dispatch_runs=[[old], [old]])
    status, out = call("run_dispatch", env, run_id=None, workflow="deploy.yml", ref="agent/x")
    assert out["run"] is None  # the one run listed was already there before the dispatch


@pytest.mark.parametrize("extra", [
    {"workflow": "../x.yml"}, {"workflow": "a b.yml"}, {"workflow": ""}, {"workflow": "deploy"},
    {"ref": "../x"}, {"ref": ""}, {"ref": "-x"}, {"ref": "c" * 40},
    {"inputs": "x"}, {"inputs": {"a": {"nested": 1}}}, {"inputs": {"bad key": "v"}}, {"inputs": {"a": "x" * 1001}},
    {"inputs": {f"k{i}": "v" for i in range(26)}},
])
def test_dispatch_validates_its_arguments_before_any_github_call(extra):
    env = Env()
    args = {"workflow": "deploy.yml", "ref": "v4/main"}
    args.update(extra)
    st, out = call("run_dispatch", env, run_id=None, **args)
    assert st == 400 and out["code"] == "INVALID_INPUT" and not env.calls


def test_dispatch_on_the_production_branch_is_io_s():
    env = Env()
    st, out = call("run_dispatch", env, run_id=None, workflow="deploy.yml", ref="main")
    assert st == 403 and out["code"] == "PRODUCTION_IS_IOS" and "production" in out["message"]
    assert not env.writes() and not env.log_lines


def test_dispatch_names_a_missing_workflow():
    st, out = call("run_dispatch", Env(post_status=404, post_data={"message": "Not Found"}), run_id=None, workflow="nope.yml", ref="v4/main")
    assert st == 404 and out["code"] == "WORKFLOW_NOT_FOUND"


def test_dispatch_of_a_workflow_without_the_trigger_is_not_allowed_now():
    st, out = call("run_dispatch", Env(post_status=422, post_data={"message": "Workflow does not have 'workflow_dispatch' trigger"}),
                   run_id=None, workflow="ci.yml", ref="v4/main")
    assert st == 409 and out["code"] == "NOT_ALLOWED_NOW" and "workflow_dispatch" in out["message"]


# ---------------------------------------------------------------------------------------------------- production runs

def test_a_run_of_the_production_branch_is_never_re_run_or_started():
    for verb, conclusion in (("run_rerun", "failure"), ("run_start", "action_required")):
        env = Env(run=run_obj(branch="main", conclusion=conclusion))
        st, out = call(verb, env)
        assert st == 403 and out["code"] == "PRODUCTION_IS_IOS", verb
        assert not env.writes() and not env.log_lines


def test_a_run_of_a_pull_request_into_the_production_branch_is_never_re_run_or_started():
    prs = [{"number": 3, "base": {"ref": "main"}, "head": {"ref": "auto/promote-v4main-to-main-abc"}}]
    for verb, conclusion in (("run_rerun", "failure"), ("run_start", "action_required")):
        env = Env(run=run_obj(branch="auto/promote-v4main-to-main-abc", conclusion=conclusion, event="pull_request", prs=prs))
        st, out = call(verb, env)
        assert st == 403 and out["code"] == "PRODUCTION_IS_IOS", verb
        assert not env.writes()


def test_a_working_branch_run_on_enceladus_is_fine_and_a_repo_with_no_separate_branch_keeps_its_default_branch_for_io():
    st, out = call("run_rerun", Env(run=run_obj(branch="v4/main")))
    assert st == 200
    plain = Env(task=task(github_repo="NX-2021-L/plain"), run=run_obj(branch="main", repo="NX-2021-L/plain"))
    st, out = dr.run("run_rerun", plain.deps(lease_repos=NO_LEASE), PROJECT, TASK, body())
    assert st == 403 and out["code"] == "PRODUCTION_IS_IOS"  # io_word mark, default branch is production
    finance = Env(task=task(github_repo="NX-2021-L/finance"), run=run_obj(branch="main", repo="NX-2021-L/finance"), tip=HEAD)
    st, out = dr.run("run_rerun", finance.deps(lease_repos=NO_LEASE), PROJECT, TASK, body())
    assert st == 200  # a when_green repo's default branch is a working branch


# ---------------------------------------------------------------------------------------------------- the caller checks (the same as the pr verbs)

@pytest.mark.parametrize("verb,extra", [("run_rerun", {}), ("run_start", {}), ("run_dispatch", {"workflow": "deploy.yml", "ref": "v4/main"})])
class TestCallerChecks:
    def test_a_caller_that_is_not_a_session_is_refused_and_nothing_is_called(self, verb, extra):
        env = Env()
        st, out = dr.run(verb, env.deps(), PROJECT, TASK, body(provider="not-a-session", **extra))
        assert st == 403 and out["code"] == "CALLER_NOT_A_SESSION" and not env.calls and not env.log_lines

    def test_a_bad_claim_is_refused(self, verb, extra):
        env = Env(claim_error=dw.DeskWriteError(403, "SCI_REQUIRED", "a valid Session Claim ID is required"))
        st, out = dr.run(verb, env.deps(), PROJECT, TASK, body(**extra))
        assert st == 403 and out["code"] == "SCI_REQUIRED" and not env.calls

    def test_a_claim_check_that_fails_is_a_typed_503(self, verb, extra):
        env = Env(claim_error=RuntimeError("boom"))
        st, out = dr.run(verb, env.deps(), PROJECT, TASK, body(**extra))
        assert st == 503 and out["code"] == "CLAIM_CHECK_UNAVAILABLE" and not env.calls

    def test_the_session_must_hold_the_checkout(self, verb, extra):
        env = Env(task=task(active_agent_session_id="ENC-SES-OTH"))
        st, out = dr.run(verb, env.deps(), PROJECT, TASK, body(**extra))
        assert st == 403 and out["code"] == "CHECKOUT_REQUIRED" and out["checkout_holder"] == "ENC-SES-OTH" and not env.calls

    def test_an_unknown_task_and_an_unreadable_tracker(self, verb, extra):
        st, out = dr.run(verb, Env(task=None).deps(), PROJECT, TASK, body(**extra))
        assert st == 404 and out["code"] == "NOT_FOUND"
        st, out = dr.run(verb, Env(task_exc=RuntimeError("x")).deps(), PROJECT, TASK, body(**extra))
        assert st == 503 and out["code"] == "TRACKER_UNAVAILABLE"

    def test_the_repo_must_be_registered_and_carry_the_write_flag(self, verb, extra):
        env = Env(task=task(github_repo="NX-2021-L/invented"))
        st, out = dr.run(verb, env.deps(), PROJECT, TASK, body(**extra))
        assert st == 404 and out["code"] == "REPO_NOT_REGISTERED" and not env.calls
        env = Env(task=task(github_repo="NX-2021-L/ro"))
        st, out = dr.run(verb, env.deps(lease_repos=NO_LEASE), PROJECT, TASK, body(**extra))
        assert st == 403 and out["code"] == "REPO_NOT_WRITABLE" and not env.calls
        st, out = dr.run(verb, Env(registry_exc=RuntimeError("denied")).deps(), PROJECT, TASK, body(**extra))
        assert st == 503 and out["code"] == "REGISTRY_UNAVAILABLE"

    def test_a_lease_repo_needs_the_lease_for_this_session(self, verb, extra):
        for lease_body in ({"allowed": False, "reason": "no_lease"}, {"allowed": False, "reason": "revoked"}, {}):
            env = Env(lease_body=lease_body)
            st, out = dr.run(verb, env.deps(), PROJECT, TASK, body(**extra))
            assert st == 403 and out["code"] == "WRITE_VERB_NOT_ALLOWED" and not env.calls and not env.log_lines
        env = Env(lease_body={"allowed": False, "reason": "revoked"})
        st, out = dr.run(verb, env.deps(), PROJECT, TASK, body(**extra))
        assert out["lease_reason"] == "revoked"

    def test_a_lease_route_that_fails_refuses_the_verb(self, verb, extra):
        env = Env(lease_exc=RuntimeError("down"))
        st, out = dr.run(verb, env.deps(), PROJECT, TASK, body(**extra))
        assert st == 503 and out["code"] == "LEASE_CHECK_FAILED" and not env.calls

    def test_an_unconfigured_desk_does_nothing(self, verb, extra):
        env = Env()
        st, out = dr.run(verb, env.deps(lease_repos=frozenset()), PROJECT, TASK, body(**extra))
        assert st == 503 and out["code"] == "DESK_NOT_CONFIGURED" and not env.calls
        st, out = dr.run(verb, env.deps(lease_api_base=""), PROJECT, TASK, body(**extra))
        assert st == 503 and out["code"] == "DESK_NOT_CONFIGURED" and not env.calls

    def test_the_audit_line_must_be_written_or_nothing_is_done(self, verb, extra):
        run_ = run_obj(conclusion="action_required") if verb == "run_start" else run_obj()
        for kwargs in ({"log_status": 500}, {"log_exc": RuntimeError("down")}):
            env = Env(run=run_, **kwargs)
            st, out = dr.run(verb, env.deps(), PROJECT, TASK, body(**extra))
            assert st == 503 and out["code"] == "AUDIT_WRITE_FAILED" and not env.writes()
        env = Env(run=run_)
        st, out = dr.run(verb, env.deps(with_log=False), PROJECT, TASK, body(**extra))
        assert st == 503 and out["code"] == "AUDIT_WRITE_FAILED" and not env.writes()

    def test_a_write_that_raises_is_desk_internal_and_is_never_retried(self, verb, extra):
        run_ = run_obj(conclusion="action_required") if verb == "run_start" else run_obj()
        env = Env(run=run_, post_exc=TimeoutError("socket"))
        st, out = dr.run(verb, env.deps(), PROJECT, TASK, body(**extra))
        assert st == 500 and out["code"] == "DESK_INTERNAL" and "may or may not have changed" in out["message"]
        posts = [c for c in env.calls if c[0] == "POST"]
        assert len(posts) == 1  # one attempt, no loop
        assert "TimeoutError" == out["error_type"]

    def test_the_apps_missing_actions_permission_is_named_and_is_io_s(self, verb, extra):
        run_ = run_obj(conclusion="action_required") if verb == "run_start" else run_obj()
        env = Env(run=run_, post_status=403, post_data={"message": "Resource not accessible by integration"})
        st, out = dr.run(verb, env.deps(), PROJECT, TASK, body(**extra))
        assert st == 403 and out["code"] == "ACTIONS_WRITE_NOT_GRANTED" and "io's" in out["message"]


# ---------------------------------------------------------------------------------------------------- no Environment approval, anywhere

FORBIDDEN_FRAGMENTS = (
    "pending_deployments", "pending-deployments", "deployment_protection_rule", "deployment_review", "deployment-review",
    "/deployments", "/environments", "environment_name", "state=approved", "state\": \"approved",
)
ALLOWED_PATHS = (
    r"^/repos/[^/]+/[^/]+$",
    r"^/repos/[^/]+/[^/]+/branches/[^?]+$",
    r"^/repos/[^/]+/[^/]+/actions/workflows/\d+$",
    r"^/repos/[^/]+/[^/]+/actions/runs/\d+$",
    r"^/repos/[^/]+/[^/]+/actions/runs/\d+/(rerun-failed-jobs|rerun|approve)$",
    r"^/repos/[^/]+/[^/]+/actions/workflows/[^/]+/runs\?event=workflow_dispatch&branch=[^&]+&per_page=5$",
    r"^/repos/[^/]+/[^/]+/actions/workflows/[^/]+/dispatches$",
)


def test_no_source_in_the_run_path_has_an_environment_approval_call():
    here = os.path.dirname(os.path.abspath(__file__))
    github = os.path.join(here, "..", "github_integration")
    sources = {
        "desk_runs.py": os.path.join(here, "desk_runs.py"),
        "desk_reads.py": os.path.join(github, "desk_reads.py"),
    }
    for name, path in sources.items():
        text = open(path, encoding="utf-8").read().lower()
        # the refusal text may say "Environment gate"; no URL, endpoint or payload for an approval may appear
        code_only = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
        for frag in FORBIDDEN_FRAGMENTS:
            assert frag.lower() not in code_only, f"{name} contains {frag}"


def test_every_github_path_any_run_verb_sends_is_on_the_short_allow_list():
    seen = set()
    scenarios = [
        ("run_rerun", Env(), {}), ("run_rerun", Env(run=run_obj(conclusion="success")), {"failed_only": False}),
        ("run_start", Env(run=run_obj(conclusion="action_required")), {}),
        ("run_dispatch", Env(), {"workflow": "deploy.yml", "ref": "v4/main", "inputs": {"a": "b"}}),
        ("run_rerun", Env(run=run_obj(status="waiting", conclusion=None)), {}),
        ("run_start", Env(run=run_obj(status="waiting", conclusion=None)), {}),
        ("run_rerun", Env(run=run_obj(branch="main")), {}),
    ]
    for verb, env, extra in scenarios:
        args = dict(extra)
        if verb == "run_dispatch":
            args["run_id"] = None
        dr.run(verb, env.deps(), PROJECT, TASK, body(**args))
        for method, path, perms, payload in env.calls:
            seen.add((method, path))
            assert any(re.match(p, path) for p in ALLOWED_PATHS), f"{method} {path} is not on the allow list"
            assert perms == {"actions": "write"}
            assert not any(f in path.lower() for f in FORBIDDEN_FRAGMENTS)
            assert not any(f in str(payload).lower() for f in FORBIDDEN_FRAGMENTS)
    assert any(p.endswith("/approve") for _, p in seen)  # the allow list is not vacuous: run_start's own approve is exercised
    assert not any("pending" in p or "deployment" in p for _, p in seen)


def test_the_refusal_names_the_gate_as_io_s_in_plain_words():
    assert "io" in dr.ENVIRONMENT_GATE_RULE and "never approves" in dr.ENVIRONMENT_GATE_RULE and "waits" in dr.ENVIRONMENT_GATE_RULE


def test_the_one_token_scope_is_actions_write_and_nothing_else():
    assert dict(dr.RUN_WRITE_PERMISSIONS) == {"actions": "write"}
    assert "workflows" not in dr.RUN_WRITE_PERMISSIONS and "contents" not in dr.RUN_WRITE_PERMISSIONS


def test_the_route_table_has_exactly_the_four_verbs_and_they_are_not_the_pull_request_verbs():
    assert set(dr.VERBS) == {"run_rerun", "run_start", "run_dispatch", "run_cancel"}  # ENC-TSK-U07: + run_cancel
    assert not (set(dr.VERBS) & set(dw.VERBS))


# ---------------------------------------------------------------------------------------------------- the function's own wiring

def _load_function():
    import importlib.util

    spec = importlib.util.spec_from_file_location("checkout_service_t66_0r_wiring", os.path.join(HERE, "lambda_function.py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


def test_the_function_routes_the_three_verbs_and_answers_in_the_pull_request_verbs_envelope(monkeypatch):
    fn = _load_function()
    env = Env()
    monkeypatch.setattr(fn, "_desk_deps", lambda: env.deps())
    for verb in ("run_rerun", "run_start", "run_dispatch"):
        parsed = fn._parse_path(f"/api/v1/checkout/enceladus/task/{TASK}/{verb}")
        assert parsed["route"] == "task_action" and parsed["action"] == verb and verb in fn._desk_runs.VERBS
    ok = fn._handle_desk_run("run_rerun", PROJECT, TASK, body())
    assert ok["statusCode"] == 200 and '"verb": "run_rerun"' in ok["body"]
    refused = fn._handle_desk_run("run_rerun", PROJECT, TASK, body(provider="nobody"))
    assert refused["statusCode"] == 403 and "CALLER_NOT_A_SESSION" in refused["body"]
    assert fn._wa_tool_for("POST", f"/api/v1/checkout/enceladus/task/{TASK}/run_rerun")[0] == "checkout.run_rerun"  # the write-audit line names it


# ---------------------------------------------------------------------------------------------------- the four guards (coordination review, 2026-12-23)

@pytest.mark.parametrize("workflow", [
    "iam-coordination-api-gamma-govversion-grant.yml", "IAM-anything.yml", "iam-x.yaml", "governance-prod-backstop-grant.yml",
    "cloudformation-github-roles-stack-deploy.yml", "opensearch-failover-drill.yml", "Opensearch-Failover-Drill.yml",
])
def test_dispatch_refuses_the_io_only_workflows_before_the_audit_line(workflow):
    env = Env()
    st, out = call("run_dispatch", env, run_id=None, workflow=workflow, ref="v4/main")
    assert st == 403 and out["code"] == "WORKFLOW_IS_IOS" and "io" in out["message"]
    assert not env.writes() and not env.log_lines


def test_a_numeric_workflow_id_is_resolved_to_its_file_before_the_list_is_applied():
    env = Env(workflow_files={"4242": "iam-coordination-api-gamma-govversion-grant.yml", "4343": "deploy.yml"})
    st, out = call("run_dispatch", env, run_id=None, workflow="4242", ref="v4/main")
    assert st == 403 and out["code"] == "WORKFLOW_IS_IOS" and not env.writes() and not env.log_lines
    st, out = call("run_dispatch", env, run_id=None, workflow="4343", ref="v4/main")
    assert st == 200 and out["dispatched"] is True and any(c[1].endswith("/workflows/4343/dispatches") for c in env.writes())


def test_a_numeric_id_that_cannot_be_resolved_is_refused_and_nothing_is_written():
    env = Env()
    st, out = call("run_dispatch", env, run_id=None, workflow="999", ref="v4/main")
    assert st == 404 and out["code"] == "WORKFLOW_NOT_FOUND" and not env.writes() and not env.log_lines


def test_shared_layer_build_is_dispatched_only_with_dry_run_true():
    for inputs in (None, {}, {"dry_run": "false"}, {"dry_run": False}, {"other": "x"}):
        env = Env()
        kw = {"inputs": inputs} if inputs is not None else {}
        st, out = call("run_dispatch", env, run_id=None, workflow="shared-layer-build.yml", ref="v4/main", **kw)
        assert st == 403 and out["code"] == "WORKFLOW_IS_IOS" and not env.writes(), inputs
    for inputs in ({"dry_run": True}, {"dry_run": "true"}, {"dry_run": "True"}):
        env = Env()
        st, out = call("run_dispatch", env, run_id=None, workflow="shared-layer-build.yml", ref="v4/main", inputs=inputs)
        assert st == 200 and out["dispatched"] is True, inputs
        assert env.writes()[0][3]["inputs"] == {"dry_run": inputs["dry_run"] if isinstance(inputs["dry_run"], str) else "true"}


def test_an_ordinary_workflow_still_dispatches():
    env = Env()
    st, out = call("run_dispatch", env, run_id=None, workflow="deploy.yml", ref="v4/main")
    assert st == 200 and out["dispatched"] is True


@pytest.mark.parametrize("verb,conclusion", [("run_start", "action_required"), ("run_rerun", "failure")])
def test_a_run_from_a_fork_is_never_started_or_re_run(verb, conclusion):
    for repo in ("someone-else/enceladus", "", None):
        run = run_obj(conclusion=conclusion, event="pull_request", repo=repo or "x/y")
        if repo is None:
            run.pop("head_repository")
        env = Env(run=run)
        st, out = call(verb, env)
        assert st == 403 and out["code"] == "FORK_RUN_IS_IOS" and "fork" in out["message"], (verb, repo)
        assert not env.writes() and not env.log_lines
    env = Env(run=run_obj(conclusion=conclusion, repo=REPO.upper()))
    assert call(verb, env)[0] == 200  # the same repo, however its name is cased


PROD_PRS = [{"number": 3, "base": {"ref": "main"}, "head": {"ref": "auto/promote"}}]


@pytest.mark.parametrize("verb,conclusion", [("run_start", "action_required"), ("run_rerun", "failure")])
def test_io_word_lifts_the_production_rule_for_a_pull_request_into_production_and_says_so_in_the_audit(verb, conclusion):
    env = Env(run=run_obj(branch="auto/promote", conclusion=conclusion, event="pull_request", prs=PROD_PRS))
    st, out = call(verb, env, io_word=True)
    assert st == 200 and out["on_io_word"] is True
    assert len(env.writes()) == 1 and len(env.log_lines) == 1 and "on io's word as the session stated it" in env.log_lines[0]
    # without it, still refused
    env = Env(run=run_obj(branch="auto/promote", conclusion=conclusion, event="pull_request", prs=PROD_PRS))
    st, out = call(verb, env)
    assert st == 403 and out["code"] == "PRODUCTION_IS_IOS" and not env.writes()
    env = Env(run=run_obj(branch="auto/promote", conclusion=conclusion, event="pull_request", prs=PROD_PRS))
    assert call(verb, env, io_word=False)[1]["code"] == "PRODUCTION_IS_IOS"


@pytest.mark.parametrize("verb,conclusion", [("run_start", "action_required"), ("run_rerun", "failure")])
def test_io_word_also_lifts_the_delivery_lease_for_a_pull_request_run_and_only_for_that(verb, conclusion):
    pr_run = run_obj(branch="agent/x", conclusion=conclusion, event="pull_request")
    held = Env(run=pr_run, lease_body={"allowed": False, "reason": "no_lease"})
    st, out = call(verb, held)
    assert st == 403 and out["code"] == "WRITE_VERB_NOT_ALLOWED"
    held = Env(run=pr_run, lease_body={"allowed": False, "reason": "no_lease"})
    st, out = call(verb, held, io_word=True)
    assert st == 200 and out["on_io_word"] is True
    # a push run: io_word buys nothing, the lease applies after all and no write is made
    push = Env(run=run_obj(branch="agent/x", conclusion=conclusion, event="push"), lease_body={"allowed": False, "reason": "no_lease"})
    st, out = call(verb, push, io_word=True)
    assert st == 403 and out["code"] == "WRITE_VERB_NOT_ALLOWED" and not push.writes() and not push.log_lines


@pytest.mark.parametrize("verb,conclusion,event", [("run_start", "action_required", "push"), ("run_rerun", "failure", "push"),
                                                   ("run_start", "action_required", "workflow_dispatch"), ("run_rerun", "failure", "workflow_dispatch")])
def test_io_word_alone_never_lifts_the_production_rule_for_a_push_or_dispatch_run(verb, conclusion, event):
    # ENC-TSK-U07: io's word on a production-branch run now needs the head_sha too and then the decision order (test_desk_gates_u07.py);
    # io_word alone is refused before anything is read or written.
    env = Env(run=run_obj(branch="main", conclusion=conclusion, event=event))
    st, out = call(verb, env, io_word=True)
    if verb == "run_rerun":
        assert st == 400 and out["code"] == "INVALID_INPUT" and "head_sha" in out["message"] and not env.writes() and not env.log_lines
    else:  # run_start is for runs GitHub holds as action_required (pull_request runs); it never takes the production word
        assert st == 403 and out["code"] == "PRODUCTION_IS_IOS" and not env.writes() and not env.log_lines
    env = Env(run=run_obj(branch="main", conclusion=conclusion, event=event))
    st, out = call(verb, env)
    assert st == 403 and out["code"] == "PRODUCTION_IS_IOS" and not env.writes() and not env.log_lines


@pytest.mark.parametrize("verb", ["run_start", "run_rerun"])
def test_io_word_never_lifts_a_waiting_run_or_a_pull_request_run_whose_own_branch_is_production(verb):
    env = Env(run=run_obj(branch="auto/promote", status="waiting", conclusion=None, event="pull_request", prs=PROD_PRS))
    st, out = call(verb, env, io_word=True)
    assert st == 403 and out["code"] == "ENVIRONMENT_GATE_IS_IOS" and not env.writes()
    env = Env(run=run_obj(branch="main", conclusion="action_required" if verb == "run_start" else "failure", event="pull_request"))
    st, out = call(verb, env, io_word=True)
    assert st == 403 and out["code"] == "PRODUCTION_IS_IOS" and not env.writes()


@pytest.mark.parametrize("verb", ["run_start", "run_rerun"])
def test_io_word_does_not_lift_the_fork_guard(verb):
    env = Env(run=run_obj(branch="auto/promote", conclusion="action_required" if verb == "run_start" else "failure",
                          event="pull_request", prs=PROD_PRS, repo="someone-else/enceladus"))
    st, out = call(verb, env, io_word=True)
    assert st == 403 and out["code"] == "FORK_RUN_IS_IOS" and not env.writes()


@pytest.mark.parametrize("verb", ["run_start", "run_rerun"])
@pytest.mark.parametrize("bad", ["true", 1, "yes", [True]])
def test_a_non_boolean_io_word_is_refused(verb, bad):
    env = Env()
    st, out = call(verb, env, io_word=bad)
    assert st == 400 and out["code"] == "INVALID_INPUT" and not env.calls


def test_dispatch_takes_io_word_only_for_the_production_branch():
    # ENC-TSK-U07: io_word with head_sha on a ref that is not the production branch, or io_word alone, or a non-boolean, is refused untouched
    for over in ({"io_word": True, "head_sha": HEAD}, {"io_word": True}, {"io_word": "true"}, {"head_sha": HEAD}):
        env = Env()
        st, out = call("run_dispatch", env, run_id=None, workflow="deploy.yml", ref="v4/main", **over)
        assert st == 400 and out["code"] == "INVALID_INPUT" and not env.writes() and not env.log_lines, over
    env = Env()
    assert call("run_dispatch", env, run_id=None, workflow="deploy.yml", ref="v4/main", io_word=False)[0] == 200


def test_re_running_an_old_push_run_of_the_working_branch_is_refused_and_names_the_tip():
    tip = "d" * 40
    env = Env(run=run_obj(branch="v4/main", event="push", sha=HEAD), tip=tip)
    st, out = call("run_rerun", env)
    assert st == 409 and out["code"] == "STALE_RUN" and tip in out["message"] and out["branch_tip"] == tip and not env.writes() and not env.log_lines
    # the run on the tip is fine
    env = Env(run=run_obj(branch="v4/main", event="push", sha=tip), tip=tip)
    assert call("run_rerun", env)[0] == 200


def test_the_stale_guard_is_for_push_runs_of_the_working_branch_only():
    tip = "d" * 40
    for run in (run_obj(branch="agent/x", event="push"), run_obj(branch="v4/main", event="pull_request"),
                run_obj(branch="v4/main", event="workflow_dispatch")):
        env = Env(run=run, tip=tip)
        assert call("run_rerun", env)[0] == 200, run["event"] + run["head_branch"]
    # a repo with no separate working branch uses its default branch as the working branch
    finance = Env(task=task(github_repo="NX-2021-L/finance"), run=run_obj(branch="main", event="push", repo="NX-2021-L/finance"), tip=tip)
    st, out = dr.run("run_rerun", finance.deps(lease_repos=NO_LEASE), PROJECT, TASK, body())
    assert st == 409 and out["code"] == "STALE_RUN"


@pytest.mark.parametrize("ref", ["refs/heads/main", "heads/main", "tags/v1", "refs/tags/v1", "refs/heads/v4/main"])
def test_dispatch_refuses_a_qualified_ref_so_the_production_check_cannot_be_walked_round(ref):
    env = Env()
    st, out = call("run_dispatch", env, run_id=None, workflow="deploy.yml", ref=ref)
    assert st == 400 and out["code"] == "INVALID_INPUT" and "bare branch or tag name" in out["message"]
    assert not env.writes() and not env.log_lines


def test_dispatch_on_the_bare_production_name_is_still_the_production_refusal_and_case_is_compared_as_is():
    st, out = call("run_dispatch", Env(), run_id=None, workflow="deploy.yml", ref="main")
    assert st == 403 and out["code"] == "PRODUCTION_IS_IOS"
    st, out = call("run_dispatch", Env(), run_id=None, workflow="deploy.yml", ref="v4/main")
    assert st == 200
