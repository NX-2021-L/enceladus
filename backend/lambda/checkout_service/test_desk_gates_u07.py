"""ENC-TSK-U07 (DOC-0084FDA399CA G3, G4): the decision order for a run on a repo's production branch, and github.run.cancel.

Fakes only (see test_desk_runs_t66_0r.py). The order under test: deny-list; gate proven at call time (workflow file + reusable
workflows + Environments API); run_mark io_word on a repo with no separate working branch; else refused with a code that names
the missing piece. Audit line first, saying which rule allowed it; approving or cancelling a waiting run is never done.
"""
import base64
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))

import desk_gates as dg  # noqa: E402
import desk_runs as dr  # noqa: E402
import desk_writes as dw  # noqa: E402
from enceladus_shared import code_repos  # noqa: E402
from test_desk_runs_t66_0r import Env, HEAD, SES, SCI, PROJECT, TASK, run_obj, task  # noqa: E402

REGISTRY = code_repos.build_registry([
    {"project_id": "enceladus", "code_repos": [
        {"repo": "NX-2021-L/enceladus", "read_class": "readable", "write": True, "default_ref": "v4/main", "merge_mark": "io_word"},
    ]},
    {"project_id": "enceladus-marked", "code_repos": [  # a two-branch repo whose entry says run_mark io_word: the mark is never honoured
        {"repo": "NX-2021-L/twobranch", "read_class": "readable", "write": True, "default_ref": "dev", "merge_mark": "io_word", "run_mark": "io_word"},
    ]},
    {"project_id": "solo-on", "code_repos": [
        {"repo": "NX-2021-L/solo-on", "read_class": "readable", "write": True, "merge_mark": "io_word", "run_mark": "io_word"},
    ]},
    {"project_id": "solo-off", "code_repos": [
        {"repo": "NX-2021-L/solo-off", "read_class": "readable", "write": True, "merge_mark": "io_word"},
    ]},
    {"project_id": "solo-same", "code_repos": [  # default_ref equal to the default branch is still no separate working branch
        {"repo": "NX-2021-L/solo-same", "read_class": "readable", "write": True, "default_ref": "main", "merge_mark": "io_word", "run_mark": "io_word"},
    ]},
])

DEPLOY_JOB = """
  deploy:
    runs-on: ubuntu-latest
    environment: {env}
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::1:role/x
      - run: aws lambda update-function-code --function-name f
"""


def wf(jobs_yaml, header="name: Deploy\non:\n  workflow_dispatch:\n    inputs:\n      target:\n        type: string\n"):
    return header + "jobs:" + jobs_yaml


def gated(env="prod"):
    return wf(DEPLOY_JOB.format(env=env))


UNGATED = wf(DEPLOY_JOB.replace("    environment: {env}\n", ""))
INERT = wf("\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hello\n")
PROTECTED = {"protection_rules": [{"type": "required_reviewers", "reviewers": [{"type": "User", "reviewer": {"login": "io"}}]}], "can_admins_bypass": False}


class GEnv(Env):
    def __init__(self, **over):
        self.files = {"deploy.yml": gated()}
        self.environments = {"prod": PROTECTED}
        self.variables = {}
        self.contents_status = None
        self.repo_default = {}
        super().__init__(**over)
        self.repo_name = None

    def gh(self, method, path, perms, body):
        m = re.match(r"^/repos/([^/]+/[^/]+)/contents/\.github/workflows/([^?]+)\?ref=(.+)$", path)
        if method == "GET" and m:
            self.calls.append((method, path, dict(perms), body))
            if self.contents_status:
                return self.contents_status, {"message": "Resource not accessible by integration"}
            text = self.files.get(m.group(2))
            if text is None:
                return 404, {"message": "Not Found"}
            return 200, {"encoding": "base64", "content": base64.b64encode(text.encode()).decode()}
        m = re.match(r"^/repos/[^/]+/[^/]+/environments/([^/]+)$", path)
        if method == "GET" and m:
            self.calls.append((method, path, dict(perms), body))
            e = self.environments.get(m.group(1))
            return (200, dict(e, name=m.group(1))) if e is not None else (404, {"message": "Not Found"})
        m = re.match(r"^/repos/[^/]+/[^/]+/actions/variables/([^/]+)$", path)
        if method == "GET" and m:
            self.calls.append((method, path, dict(perms), body))
            v = self.variables.get(m.group(1))
            return (200, {"name": m.group(1), "value": v}) if v is not None else (404, {"message": "Not Found"})
        return super().gh(method, path, perms, body)


def b(**over):
    base = {"provider": SES, "sci": SCI, "governance_hash": "h" * 64}
    base.update(over)
    return base


def dispatch(env, project="enceladus", repo_task=None, **over):
    if repo_task:
        env.task = task(github_repo=repo_task)
    args = {"workflow": "deploy.yml", "ref": "main", "io_word": True, "head_sha": env.tip}
    args.update(over)
    return dr.run("run_dispatch", env.deps(), project, TASK, b(**args))


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(dr, "_sleep", lambda s: None)


def make(registry=REGISTRY, **over):
    env = GEnv(**over)
    env.registry = registry
    env.dispatch_runs = [[], [{"id": 900, "name": "Deploy", "event": "workflow_dispatch", "status": "waiting", "conclusion": None, "html_url": "u", "head_sha": HEAD}]]
    return env


def post_calls(env):
    return [c for c in env.calls if c[0] == "POST"]


# ---------------------------------------------------------------------------- the expression evaluator


class _Vars:
    def __init__(self, **v):
        self.v = v

    def get(self, name):
        if name not in self.v:
            raise dg.Unprovable(f"variable {name} does not exist")
        return self.v[name]


def ev(expr, inputs=None, ref="main", event="workflow_dispatch", **variables):
    return dg.evaluate(expr, dg.Context(ref, event, inputs, _Vars(**variables)))


def test_the_evaluator_follows_github_semantics_for_the_forms_environments_use():
    assert ev("'prod'") == "prod"
    assert ev("inputs.t == 'gamma' && 'gamma' || 'prod'", {"t": "gamma"}) == "gamma"
    assert ev("inputs.t == 'gamma' && 'gamma' || 'prod'", {"t": "other"}) == "prod"
    assert ev("github.event.inputs.t == 'GAMMA' && 'gamma' || 'prod'", {"t": "gamma"}) == "gamma"  # == is case-insensitive
    assert ev("startsWith(github.ref, 'refs/heads/v4/') && 'gamma' || 'prod'", ref="v4/main") == "gamma"
    assert ev("startsWith(github.ref, 'refs/heads/v4/') && 'gamma' || 'prod'", ref="main") == "prod"
    assert ev("github.ref_name == 'main' && 'prod'") == "prod"
    assert ev("!(github.event_name == 'push') && 'x' || 'y'", event="push") == "y"
    assert ev("vars.E", E="prod") == "prod"
    assert ev("inputs.missing || 'prod'", {}) == "prod"  # a missing input is empty, as on GitHub


@pytest.mark.parametrize("expr", [
    "needs.resolve.outputs.environment", "matrix.env", "env.X", "secrets.S", "steps.a.outputs.b", "format('{0}', 'x')",
    "inputs.t", "github.actor", "'unterminated", "1 + 2", "vars.NOPE",
])
def test_everything_else_is_unprovable(expr):
    inputs = None if expr == "inputs.t" else {"t": "prod"}
    with pytest.raises(dg.Unprovable):
        ev(expr, inputs)


# ---------------------------------------------------------------------------- dispatch on the production branch: the gate


def test_gate_proven_allows_a_dispatch_on_io_word_with_audit_first_and_least_rights_tokens():
    env = make()
    st, out = dispatch(env)
    assert st == 200 and out["dispatched"] is True and out["production_rule"] == "gate_proven" and out["environments"] == ["prod"]
    assert out["on_io_word"] is True
    assert len(env.log_lines) == 1 and "allowed by rule gate_proven" in env.log_lines[0] and "Environment prod" in env.log_lines[0]
    order = [e[0] for e in env.events]
    assert order.index("log") < max(i for i, e in enumerate(env.events) if e[0] == "gh" and e[1] == "POST")
    reads = [c for c in env.calls if "/contents/" in c[1] or "/environments/" in c[1]]
    assert reads and all(c[2] == dg.GATE_READ_PERMISSIONS for c in reads)
    assert dg.GATE_READ_PERMISSIONS == {"contents": "read", "environments": "read", "actions_variables": "read"}
    for _m, _p, perms, _b in env.calls:
        assert "workflows" not in perms and perms.get("contents") != "write" and "deployments" not in perms
    posts = post_calls(env)
    assert len(posts) == 1 and posts[0][2] == {"actions": "write"} and posts[0][1].endswith("/dispatches")


def test_the_production_branch_is_still_io_s_without_the_word_and_a_moved_head_changes_nothing():
    env = make()
    st, out = dispatch(env, io_word=None, head_sha=None)
    assert st == 403 and out["code"] == "PRODUCTION_IS_IOS" and "io_word true" in out["message"] and not post_calls(env) and not env.log_lines
    env = make()
    st, out = dispatch(env, head_sha="d" * 40)
    assert st == 409 and out["code"] == "HEAD_MOVED" and not post_calls(env) and not env.log_lines


def test_a_sensitive_job_without_an_environment_is_refused_and_nothing_is_written():
    env = make(files={"deploy.yml": UNGATED})
    st, out = dispatch(env)
    assert st == 403 and out["code"] == "GATE_NOT_PROVEN" and out["next_step_owner"] == "io"
    assert "names no Environment" in out["message"] and not post_calls(env) and not env.log_lines


@pytest.mark.parametrize("environment,expect", [
    ({"protection_rules": [], "can_admins_bypass": False}, "no required-reviewers"),
    ({"protection_rules": [{"type": "required_reviewers", "reviewers": []}], "can_admins_bypass": False}, "no required-reviewers"),
    ({"protection_rules": [{"type": "wait_timer", "wait_timer": 5}], "can_admins_bypass": False}, "no required-reviewers"),
    (dict(PROTECTED, can_admins_bypass=True), "bypass"),
    ({k: v for k, v in PROTECTED.items() if k != "can_admins_bypass"}, "bypass"),
])
def test_an_environment_without_reviewers_or_that_admins_can_bypass_is_not_a_gate(environment, expect):
    env = make(environments={"prod": environment})
    st, out = dispatch(env)
    assert st == 403 and out["code"] == "GATE_NOT_PROVEN" and expect in out["message"] and not post_calls(env)


def test_an_environment_that_does_not_exist_is_not_a_gate():
    env = make(environments={})
    st, out = dispatch(env)
    assert st == 403 and out["code"] == "GATE_NOT_PROVEN" and "does not exist" in out["message"]


def test_a_reusable_workflow_job_without_an_environment_is_found():
    caller = wf("\n  call:\n    uses: ./.github/workflows/_deploy.yml\n")
    env = make(files={"deploy.yml": caller, "_deploy.yml": UNGATED})
    st, out = dispatch(env)
    assert st == 403 and out["code"] == "GATE_NOT_PROVEN" and "_deploy.yml" in out["message"] and not post_calls(env)
    env = make(files={"deploy.yml": caller, "_deploy.yml": gated()})
    st, out = dispatch(env)
    assert st == 200 and out["production_rule"] == "gate_proven"


def test_a_reusable_workflow_from_elsewhere_or_a_missing_one_is_refused():
    env = make(files={"deploy.yml": wf("\n  call:\n    uses: other/repo/.github/workflows/x.yml@main\n")})
    st, out = dispatch(env)
    assert st == 403 and out["code"] == "GATE_NOT_PROVEN" and "not a workflow file of this repo" in out["message"]
    env = make(files={"deploy.yml": wf("\n  call:\n    uses: ./.github/workflows/gone.yml\n")})
    st, out = dispatch(env)
    assert st == 403 and out["code"] == "GATE_NOT_PROVEN" and "does not exist" in out["message"]


def test_an_environment_expression_is_evaluated_with_the_inputs_of_this_call_so_no_input_routes_around_the_gate():
    expr = "${{ inputs.target == 'gamma' && 'gamma' || 'prod' }}"
    env = make(files={"deploy.yml": gated(f'"{expr}"')}, environments={"prod": PROTECTED, "gamma": {"protection_rules": [], "can_admins_bypass": True}})
    st, out = dispatch(env, inputs={"target": "prod"})
    assert st == 200 and out["environments"] == ["prod"]
    env = make(files={"deploy.yml": gated(f'"{expr}"')}, environments={"prod": PROTECTED, "gamma": {"protection_rules": [], "can_admins_bypass": True}})
    st, out = dispatch(env, inputs={"target": "gamma"})  # the input would route the job to an unprotected Environment
    assert st == 403 and out["code"] == "GATE_NOT_PROVEN" and "gamma" in out["message"] and not post_calls(env)


def test_expressions_the_desk_cannot_evaluate_and_empty_results_are_refused():
    for expr in ("${{ needs.resolve.outputs.environment }}", "${{ matrix.env }}", "prefix-${{ inputs.target }}"):
        env = make(files={"deploy.yml": gated(f'"{expr}"')})
        st, out = dispatch(env, inputs={"target": "prod"})
        assert st == 403 and out["code"] == "GATE_NOT_PROVEN" and not post_calls(env), expr
    env = make(files={"deploy.yml": gated("\"${{ inputs.target }}\"")})
    st, out = dispatch(env)  # no target sent: the Environment would be empty, so the job runs ungated
    assert st == 403 and out["code"] == "GATE_NOT_PROVEN" and "evaluates to nothing" in out["message"]


def test_a_repository_variable_is_resolved_through_the_api():
    env = make(files={"deploy.yml": gated("\"${{ vars.PROD_ENV }}\"")}, variables={"PROD_ENV": "prod"})
    st, out = dispatch(env)
    assert st == 200 and any("/actions/variables/PROD_ENV" in c[1] for c in env.calls)
    env = make(files={"deploy.yml": gated("\"${{ vars.PROD_ENV }}\"")}, variables={})
    st, out = dispatch(env)
    assert st == 403 and out["code"] == "GATE_NOT_PROVEN" and "does not exist" in out["message"]


def test_a_workflow_with_no_deploying_job_has_no_gate_to_prove_and_is_refused():
    env = make(files={"deploy.yml": INERT})
    st, out = dispatch(env)
    assert st == 403 and out["code"] == "GATE_NOT_PROVEN" and "no job the desk can recognise" in out["message"]


def test_a_gate_that_cannot_be_read_is_unavailable_and_names_io_as_the_next_step():
    env = make(contents_status=403)
    st, out = dispatch(env)
    assert st == 503 and out["code"] == "GATE_CHECK_UNAVAILABLE" and out["next_step_owner"] == "io" and not post_calls(env) and not env.log_lines
    env = make(files={})
    st, out = dispatch(env)
    assert st == 403 and out["code"] == "GATE_NOT_PROVEN" and "does not exist" in out["message"]


# ---------------------------------------------------------------------------- the order: deny-list, gate, run_mark, refusal


@pytest.mark.parametrize("name", ["iam-deploy-role-patch.yml", "governance-prod-backstop-grant.yml", "cloudformation-github-roles-stack-deploy.yml", "opensearch-failover-drill.yml"])
def test_the_deny_list_comes_first_even_with_a_proven_gate_and_a_run_mark(name):
    env = make(files={name: gated()})
    st, out = dispatch(env, workflow=name)
    assert st == 403 and out["code"] == "WORKFLOW_IS_IOS" and not post_calls(env) and not env.log_lines
    env = make(files={name: UNGATED})
    st, out = dispatch(env, project="solo-on", repo_task="NX-2021-L/solo-on", workflow=name, ref="main")
    assert st == 403 and out["code"] == "WORKFLOW_IS_IOS"


def test_a_single_branch_repo_with_run_mark_io_word_is_allowed_on_io_word_without_a_gate():
    env = make(files={"deploy.yml": UNGATED})
    st, out = dispatch(env, project="solo-on", repo_task="NX-2021-L/solo-on")
    assert st == 200 and out["production_rule"] == "run_mark" and out["dispatched"] is True
    assert "allowed by rule run_mark" in env.log_lines[0] and "no separate working branch" in env.log_lines[0]
    env = make(files={"deploy.yml": UNGATED})  # default_ref equal to the default branch is still a single-branch repo
    st, out = dispatch(env, project="solo-same", repo_task="NX-2021-L/solo-same")
    assert st == 200 and out["production_rule"] == "run_mark"


def test_a_proven_gate_wins_over_the_mark_and_says_so():
    env = make()
    st, out = dispatch(env, project="solo-on", repo_task="NX-2021-L/solo-on")
    assert st == 200 and out["production_rule"] == "gate_proven"


def test_a_single_branch_repo_without_run_mark_is_refused_with_a_code_that_names_the_missing_piece():
    env = make(files={"deploy.yml": UNGATED})
    st, out = dispatch(env, project="solo-off", repo_task="NX-2021-L/solo-off")
    assert st == 403 and out["code"] == "RUN_MARK_OFF" and out["next_step_owner"] == "io" and "run_mark io_word" in out["message"]
    assert not post_calls(env) and not env.log_lines


def test_a_repo_with_a_working_branch_never_gets_the_mark_even_if_the_entry_says_so():
    env = make(files={"deploy.yml": UNGATED})
    st, out = dispatch(env, project="enceladus-marked", repo_task="NX-2021-L/twobranch", ref="main")
    assert st == 403 and out["code"] == "GATE_NOT_PROVEN" and not post_calls(env)
    assert code_repos.effective_run_mark({"run_mark": "io_word", "default_ref": "dev"}, "main") == "off"
    assert code_repos.effective_run_mark({"run_mark": "io_word"}, "main") == "io_word"
    assert code_repos.effective_run_mark({"run_mark": "io_word", "default_ref": "main"}, "main") == "io_word"
    assert code_repos.effective_run_mark({"run_mark": "off"}, "main") == "off" and code_repos.effective_run_mark({}, "main") == "off"
    assert code_repos.effective_run_mark({"run_mark": "io_word", "default_ref": "dev"}) == "off"  # unknown default branch: fail closed


def test_run_mark_is_validated_on_the_registry_entry():
    base = {"repo": "o/r", "read_class": "readable", "write": True}
    entry, problems = code_repos.validate_entry(dict(base, run_mark="io_word"))
    assert not problems and entry["run_mark"] == "io_word"
    entry, problems = code_repos.validate_entry(dict(base))
    assert not problems and "run_mark" not in entry
    entry, problems = code_repos.validate_entry(dict(base, run_mark="always"))
    assert entry is None and any("run_mark" in p["pointer"] for p in problems)


def test_a_dispatch_off_the_production_branch_is_unchanged_and_takes_no_word():
    env = make(files={"deploy.yml": UNGATED})
    st, out = dispatch(env, ref="v4/main", io_word=None, head_sha=None)
    assert st == 200 and "production_rule" not in out and not [c for c in env.calls if "/contents/" in c[1]]


# ---------------------------------------------------------------------------- re-run of a production-branch run


def prod_run(**over):
    base = dict(branch="main", event="workflow_dispatch", conclusion="failure", sha=HEAD)
    base.update(over)
    r = run_obj(**base)
    r["path"] = ".github/workflows/deploy.yml@refs/heads/main"
    return r


def rerun(env, **over):
    args = {"run_id": 555, "io_word": True, "head_sha": HEAD}
    args.update(over)
    return dr.run("run_rerun", env.deps(), PROJECT, TASK, b(**args))


def test_rerun_of_a_production_run_needs_the_word_the_head_and_a_proven_gate():
    env = make(run=prod_run(event="push"), files={"deploy.yml": gated()})
    st, out = rerun(env)
    assert st == 200 and out["production_rule"] == "gate_proven" and out["rerun_requested"] is True
    assert "allowed by rule gate_proven" in env.log_lines[0] and "production branch main" in env.log_lines[0]
    assert post_calls(env)[0][2] == {"actions": "write"}
    env = make(run=prod_run(), files={"deploy.yml": gated()})
    assert rerun(env, io_word=None, head_sha=None)[1]["code"] == "PRODUCTION_IS_IOS" and not post_calls(env)


def test_rerun_of_a_production_run_refuses_a_wrong_or_stale_head_and_an_unprovable_input_expression():
    env = make(run=prod_run(), files={"deploy.yml": gated()})
    st, out = rerun(env, head_sha="d" * 40)
    assert st == 409 and out["code"] == "HEAD_MOVED" and not post_calls(env)
    env = make(run=prod_run(), files={"deploy.yml": gated()}, tip="e" * 40)
    st, out = rerun(env)
    assert st == 409 and out["code"] == "STALE_RUN" and not post_calls(env)
    expr = "\"${{ inputs.target == 'x' && 'x' || 'prod' }}\""  # the inputs of an old run are not known: not provable
    env = make(run=prod_run(), files={"deploy.yml": gated(expr)})
    st, out = rerun(env)
    assert st == 403 and out["code"] == "GATE_NOT_PROVEN" and not post_calls(env) and not env.log_lines


def test_rerun_of_a_production_run_of_a_deny_listed_workflow_or_a_waiting_run_is_refused():
    run = prod_run()
    run["path"] = ".github/workflows/iam-x.yml@refs/heads/main"
    env = make(run=run, files={"iam-x.yml": gated()})
    st, out = rerun(env)
    assert st == 403 and out["code"] == "WORKFLOW_IS_IOS" and not post_calls(env)
    env = make(run=prod_run(status="waiting", conclusion=None), files={"deploy.yml": gated()})
    st, out = rerun(env)
    assert st == 403 and out["code"] == "ENVIRONMENT_GATE_IS_IOS" and not post_calls(env)


def test_rerun_on_a_single_branch_repo_follows_the_mark():
    run = prod_run(repo="NX-2021-L/solo-on")
    env = make(run=run, files={"deploy.yml": UNGATED})
    env.task = task(github_repo="NX-2021-L/solo-on")
    st, out = rerun(env)
    assert st == 200 and out["production_rule"] == "run_mark"
    run = prod_run(repo="NX-2021-L/solo-off")
    env = make(run=run, files={"deploy.yml": UNGATED})
    env.task = task(github_repo="NX-2021-L/solo-off")
    st, out = rerun(env)
    assert st == 403 and out["code"] == "RUN_MARK_OFF"


# ---------------------------------------------------------------------------- github.run.cancel


def cancel(env, **over):
    args = {"run_id": 555}
    args.update(over)
    return dr.run("run_cancel", env.deps(), PROJECT, TASK, b(**args))


def test_cancel_on_the_working_branch_needs_the_lease_and_posts_cancel_with_the_audit_line_first():
    env = make(run=run_obj(branch="v4/main", status="in_progress", conclusion=None, event="push"))
    st, out = cancel(env)
    assert st == 200 and out["cancel_requested"] is True and "production_rule" not in out
    assert post_calls(env)[0][1].endswith("/actions/runs/555/cancel") and post_calls(env)[0][2] == {"actions": "write"}
    assert env.log_lines[0].startswith("[INFO] [RUN-CANCEL]")
    assert [e[0] for e in env.events].index("log") < [i for i, e in enumerate(env.events) if e[0] == "gh" and e[1] == "POST"][0]
    env = make(run=run_obj(branch="v4/main", status="in_progress", conclusion=None), lease_body={"allowed": False, "reason": "no_lease"})
    st, out = cancel(env)
    assert st == 403 and out["code"] == "WRITE_VERB_NOT_ALLOWED" and not post_calls(env)
    env = make(run=run_obj(branch="v4/main", status="in_progress", conclusion=None), lease_body={"allowed": False, "reason": "no_lease"})
    st, out = cancel(env, io_word=True, head_sha=HEAD)  # io's word does not stand in for the lease off the production branch
    assert st == 403 and out["code"] == "WRITE_VERB_NOT_ALLOWED" and not post_calls(env)


def test_cancel_of_a_production_run_needs_the_word_the_head_and_the_decision_order():
    run = prod_run(status="in_progress", conclusion=None)
    env = make(run=run, files={"deploy.yml": gated()})
    st, out = cancel(env)
    assert st == 403 and out["code"] == "PRODUCTION_IS_IOS" and not post_calls(env)
    st, out = cancel(env, io_word=True, head_sha=HEAD)
    assert st == 200 and out["production_rule"] == "gate_proven" and "allowed by rule gate_proven" in env.log_lines[0]
    env = make(run=run, files={"deploy.yml": UNGATED})
    st, out = cancel(env, io_word=True, head_sha=HEAD)
    assert st == 403 and out["code"] == "GATE_NOT_PROVEN" and not post_calls(env)
    env = make(run=run, files={"deploy.yml": gated()})
    st, out = cancel(env, io_word=True, head_sha="d" * 40)
    assert st == 409 and out["code"] == "HEAD_MOVED" and not post_calls(env)


def test_cancel_never_touches_a_run_waiting_at_a_gate_or_a_finished_run_or_a_fork():
    for branch in ("main", "v4/main"):
        env = make(run=run_obj(branch=branch, status="waiting", conclusion=None, event="workflow_dispatch"), files={"deploy.yml": gated()})
        st, out = cancel(env, io_word=True, head_sha=HEAD) if branch == "main" else cancel(env)
        assert st == 403 and out["code"] == "ENVIRONMENT_GATE_IS_IOS" and not post_calls(env), branch
    env = make(run=prod_run(status="completed", conclusion="success"), files={"deploy.yml": gated()})
    st, out = cancel(env, io_word=True, head_sha=HEAD)
    assert st == 409 and out["code"] == "NOT_CANCELLABLE"
    env = make(run=run_obj(branch="v4/main", status="in_progress", conclusion=None, repo="someone/else"))
    st, out = cancel(env)
    assert st == 403 and out["code"] == "FORK_RUN_IS_IOS" and not post_calls(env)


def test_cancel_of_a_pull_request_run_into_the_production_branch_stays_io_s():
    env = make(run=run_obj(branch="agent/x", status="in_progress", conclusion=None, event="pull_request", prs=[{"base": {"ref": "main"}}]))
    st, out = cancel(env)
    assert st == 403 and out["code"] == "PRODUCTION_IS_IOS" and not post_calls(env)


# ---------------------------------------------------------------------------- nothing approves or rejects a gate


def test_no_path_in_the_gate_or_run_modules_approves_rejects_or_reviews_a_deployment():
    # run_start's /approve is GitHub's approval of a run held as action_required, not an Environment approval; the existing
    # test_desk_runs_t66_0r scans for that. Here: nothing in these two modules names the deployment-review routes at all.
    for name in ("desk_gates.py", "desk_runs.py"):
        src = open(os.path.join(HERE, name)).read()
        for forbidden in ("pending_deployments", "deployment_protection_rule", "/reviews", "/deployments"):
            assert forbidden not in src, (name, forbidden)
    env = make(run=prod_run(), files={"deploy.yml": gated()})
    rerun(env)
    dispatch(make())
    for _m, p, _perms, _b in env.calls:
        assert "pending_deployments" not in p and not p.endswith("/approve")
