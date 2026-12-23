"""test_desk_reads_runs_t66_0r.py -- ENC-TSK-T66-0R (lane B): github.run.jobs and github.run.list.

The two desk reads for Actions runs, with a fake GitHub: no network, no credential, no AWS. The acceptance test at the
end starts from a merge commit sha alone, finds the deploy run and its jobs through the two reads, and passes one job
object unchanged to the checkout service's own validator, ``_validate_github_actions_deploy_evidence`` (loaded from the
function, not a copy of its field list).

Run: python3 -m pytest backend/lambda/github_integration/test_desk_reads_runs_t66_0r.py -q
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
CHECKOUT = os.path.join(HERE, "..", "checkout_service")
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))
os.environ.setdefault("GITHUB_APP_ID", "12345")
os.environ.setdefault("GITHUB_INSTALLATION_ID", "67890")

import desk_reads as dr  # noqa: E402
from enceladus_shared import code_repos  # noqa: E402

GATE = "NX-2021-L/enceladus"
NANA = "NX-2021-L/nana"
SHA = "a" * 40
MERGE = "b" * 40
INTERNAL = {"auth_mode": "internal-key"}
SECRET_TOKEN = "ghs_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
API = "https://api.github.com"


def _registry():
    return code_repos.build_registry([
        {"project_id": "enceladus", "code_repos": [{"repo": GATE, "read_class": "readable", "write": True}]},
        {"project_id": "mom", "code_repos": [{"repo": NANA, "read_class": "excluded", "write": True, "tied_to_other_people": True}]},
    ])


class FakeGitHub:
    def __init__(self):
        self.routes = []
        self.calls = []

    def add(self, prefix, body, status=200):
        self.routes.append((prefix, status, json.dumps(body).encode()))

    def request(self, url, headers, timeout):
        self.calls.append(url)
        for prefix, status, body in self.routes:
            if url.startswith(prefix):
                return status, {}, io.BytesIO(body)
        return 404, {}, io.BytesIO(b'{"message":"Not Found"}')

    def paths(self):
        return [u.split("api.github.com")[-1] for u in self.calls]


def call(route, query, gh, *, repo=GATE):
    q = dict(query)
    q.setdefault("repo", repo)
    return dr.handle(
        route, q, INTERNAL, mint=lambda bare: SECRET_TOKEN, registry=_registry(), code_repos=code_repos,
        gate_repo=GATE, transport=gh, api_base=API,
    )


def job(i, name, status="completed", conclusion="success", run_id=900, head=MERGE, steps=None):
    return {
        "id": i, "name": name, "run_id": run_id, "head_sha": head, "status": status, "conclusion": conclusion,
        "started_at": "2026-12-23T10:44:13Z", "completed_at": "2026-12-23T10:50:00Z" if status == "completed" else None,
        "html_url": f"https://github.com/o/r/actions/runs/{run_id}/job/{i}", "run_attempt": 1,
        "runner_name": "GitHub Actions 1", "labels": ["ubuntu-latest"], "check_run_url": "https://x",
        "steps": steps if steps is not None else [
            {"name": "Set up job", "status": "completed", "conclusion": "success", "number": 1, "started_at": "x", "completed_at": "y"},
            {"name": "Deploy to gamma", "status": "completed", "conclusion": "success", "number": 2, "started_at": "x", "completed_at": "y"},
        ],
    }


def run(i, name="Deploy Lambda Artifacts (Gen2)", status="completed", conclusion="success", event="push", head=MERGE, path=None):
    return {
        "id": i, "name": name, "workflow_id": 7, "event": event, "status": status, "conclusion": conclusion, "run_attempt": 1,
        "run_number": i, "created_at": f"2026-12-23T10:14:{i % 60:02d}Z", "html_url": f"https://github.com/o/r/actions/runs/{i}",
        "head_sha": head, "head_branch": "v4/main", "path": path or ".github/workflows/deploy-lambda-artifacts-gen2.yml@refs/heads/v4/main",
    }


# ---------------------------------------------------------------------------------------------------- run.jobs

def _jobs_world():
    gh = FakeGitHub()
    gh.add(f"{API}/repos/{GATE}/actions/runs/900/jobs", {"total_count": 3, "jobs": [
        job(1, "Promote preflight (v4-gamma)"), job(2, "Deploy → v4-gamma"), job(3, "Record deploy → DPL (ENC-ISS-451)"),
    ]})
    gh.add(f"{API}/repos/{GATE}/actions/runs/900", run(900))
    gh.add(f"{API}/repos/{GATE}/actions/jobs/2", job(2, "Deploy → v4-gamma"))
    return gh


def test_run_jobs_by_run_id_returns_every_job_with_the_evidence_fields_and_the_step_names():
    gh = _jobs_world()
    status, body = call("run_jobs", {"run_id": "900"}, gh)
    assert status == 200 and body["success"] is True
    assert body["count"] == 3 and body["jobs_complete"] is True
    assert body["run"]["run_id"] == 900 and body["run"]["head_sha"] == MERGE
    j = body["jobs"][1]
    for field in ("id", "name", "run_id", "head_sha", "status", "conclusion", "started_at", "completed_at"):
        assert j[field], field
    assert j["html_url"].endswith("/job/2")
    assert [s["name"] for s in j["steps"]] == ["Set up job", "Deploy to gamma"]
    assert all(set(s) == {"number", "name", "status", "conclusion"} for s in j["steps"])
    assert "filter=latest" in " ".join(gh.paths())  # the latest attempt of each job, not a superseded one


def test_run_jobs_by_job_id_returns_that_one_job_and_its_run():
    status, body = call("run_jobs", {"job_id": "2"}, _jobs_world())
    assert status == 200 and body["count"] == 1 and body["jobs"][0]["name"] == "Deploy → v4-gamma"
    assert body["run"]["run_id"] == 900


def test_run_jobs_carries_no_log_text_runner_names_or_token_and_does_not_read_a_log():
    gh = _jobs_world()
    status, body = call("run_jobs", {"run_id": "900"}, gh)
    text = json.dumps(body)
    assert SECRET_TOKEN not in text and "runner_name" not in text and "labels" not in text
    assert not any("/logs" in p for p in gh.paths())
    assert all(set(j) <= {"id", "name", "run_id", "head_sha", "status", "conclusion", "started_at", "completed_at", "html_url", "run_attempt", "steps"} for j in body["jobs"])


def test_run_jobs_on_a_read_excluded_repo_that_keeps_the_desk_names_no_steps():
    gh = FakeGitHub()
    gh.add(f"{API}/repos/{NANA}/actions/runs/900/jobs", {"total_count": 1, "jobs": [job(2, "Deploy")]})
    gh.add(f"{API}/repos/{NANA}/actions/runs/900", run(900))
    status, body = call("run_jobs", {"run_id": "900"}, gh, repo=NANA)
    assert status == 200 and body["content_withheld"] is True
    assert "steps" not in body["jobs"][0] and "head_branch" not in body["run"]
    assert body["jobs"][0]["name"] == "Deploy"  # the evidence fields stay


def test_run_jobs_marks_an_incomplete_listing():
    gh = FakeGitHub()
    gh.add(f"{API}/repos/{GATE}/actions/runs/900/jobs", {"total_count": 450, "jobs": [job(i, f"j{i}") for i in range(100)]})
    gh.add(f"{API}/repos/{GATE}/actions/runs/900", run(900))
    status, body = call("run_jobs", {"run_id": "900"}, gh)
    assert status == 200 and body["jobs_complete"] is False  # three pages were read and 450 were announced
    assert body["count"] == 300  # (the fake answers every page with the same 100)


@pytest.mark.parametrize("query", [{}, {"run_id": "1", "job_id": "2"}, {"run_id": "abc"}, {"run_id": "0"}, {"job_id": "-4"}])
def test_run_jobs_needs_exactly_one_positive_id(query):
    status, body = call("run_jobs", query, _jobs_world())
    assert status == 400 and body["error"]["code"] == "INVALID_INPUT"


def test_run_jobs_unknown_run_is_not_found_and_an_unclassified_repo_fails_closed():
    status, body = call("run_jobs", {"run_id": "4040"}, FakeGitHub())
    assert status == 404 and body["error"]["code"] == "NOT_FOUND"
    status, body = call("run_jobs", {"run_id": "900"}, _jobs_world(), repo="NX-2021-L/nowhere")
    assert status == 404 and body["error"]["code"] == "REPO_NOT_REGISTERED"


# ---------------------------------------------------------------------------------------------------- run.list

def test_run_list_by_ref_names_the_branch_and_returns_a_line_per_run_with_the_workflow_file():
    gh = FakeGitHub()
    gh.add(f"{API}/repos/{GATE}/actions/runs?branch=v4%2Fmain", {"total_count": 2, "workflow_runs": [run(902), run(901, event="pull_request")]})
    status, body = call("run_list", {"ref": "v4/main"}, gh)
    assert status == 200 and body["count"] == 2 and body["complete"] is True
    first = body["runs"][0]
    assert first["run_id"] == 902 and first["head_sha"] == MERGE and first["workflow_file"] == ".github/workflows/deploy-lambda-artifacts-gen2.yml"
    assert first["created_at"] and first["run_number"] == 902 and first["head_branch"] == "v4/main"


def test_run_list_by_head_sha_and_by_workflow_file():
    gh = FakeGitHub()
    gh.add(f"{API}/repos/{GATE}/actions/workflows/deploy.yml/runs?head_sha={MERGE}", {"total_count": 1, "workflow_runs": [run(5)]})
    status, body = call("run_list", {"head_sha": MERGE, "workflow": "deploy.yml"}, gh)
    assert status == 200 and body["runs"][0]["run_id"] == 5
    assert f"/actions/workflows/deploy.yml/runs?head_sha={MERGE}" in gh.paths()[0]


@pytest.mark.parametrize("query", [
    {}, {"ref": "v4/main", "head_sha": MERGE}, {"head_sha": "abc"}, {"ref": "../x"}, {"ref": "-x"},
    {"ref": "v4/main", "workflow": "a b.yml"}, {"ref": "v4/main", "workflow": "../x.yml"},
])
def test_run_list_validates_its_arguments(query):
    status, body = call("run_list", query, FakeGitHub())
    assert status == 400 and body["error"]["code"] == "INVALID_INPUT"


def test_run_list_on_a_read_excluded_repo_withholds_branch_names():
    gh = FakeGitHub()
    gh.add(f"{API}/repos/{NANA}/actions/runs?branch=main", {"total_count": 1, "workflow_runs": [run(1)]})
    status, body = call("run_list", {"ref": "main"}, gh, repo=NANA)
    assert status == 200 and body["content_withheld"] is True and "head_branch" not in body["runs"][0]


def test_run_list_says_when_the_list_is_cut():
    gh = FakeGitHub()
    gh.add(f"{API}/repos/{GATE}/actions/runs?branch=v4%2Fmain", {"total_count": 99, "workflow_runs": [run(i) for i in range(1, 31)]})
    status, body = call("run_list", {"ref": "v4/main"}, gh)
    assert body["count"] == 30 and body["total_count"] == 99 and body["complete"] is False


def test_the_two_routes_are_internal_key_only_and_listed():
    assert {"run_jobs", "run_list"} <= set(dr.ROUTES)
    status, body = dr.handle("run_jobs", {"repo": GATE, "run_id": "1"}, {"auth_mode": "cognito"}, mint=lambda b: "t", registry=_registry(),
                             code_repos=code_repos, gate_repo=GATE, transport=FakeGitHub(), api_base=API)
    assert status == 403


# ---------------------------------------------------------------------------------------------------- the acceptance test

def _load_checkout_function():
    sys.path.insert(0, CHECKOUT)
    spec = importlib.util.spec_from_file_location("checkout_service_t66_0r", os.path.join(CHECKOUT, "lambda_function.py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


def test_from_a_merge_sha_alone_an_agent_finds_the_deploy_run_and_one_job_passes_the_live_validator_unchanged():
    checkout = _load_checkout_function()
    validate = checkout._validate_github_actions_deploy_evidence  # the live validator itself
    gh = FakeGitHub()
    gh.add(f"{API}/repos/{GATE}/actions/runs?head_sha={MERGE}", {"total_count": 3, "workflow_runs": [
        run(901, name="CI", event="push", path=".github/workflows/ci.yml@refs/heads/v4/main"),
        run(900), run(899, name="Secrets Guardrail", event="push", path=".github/workflows/secrets.yml@refs/heads/v4/main"),
    ]})
    gh.add(f"{API}/repos/{GATE}/actions/runs/900/jobs", {"total_count": 3, "jobs": [
        job(1, "Promote preflight (v4-gamma)"), job(2, "Deploy → v4-gamma"), job(3, "Record deploy → DPL (ENC-ISS-451)"),
    ]})
    gh.add(f"{API}/repos/{GATE}/actions/runs/900", run(900))

    # 1. github.run.list on the merge commit: the deploy run is the one whose workflow file says deploy
    status, listed = call("run_list", {"head_sha": MERGE}, gh)
    deploy_runs = [r for r in listed["runs"] if "deploy" in (r["workflow_file"] or "")]
    assert status == 200 and len(deploy_runs) == 1
    # 2. github.run.jobs on that run id
    status, jobs = call("run_jobs", {"run_id": str(deploy_runs[0]["run_id"])}, gh)
    deploy_job = next(j for j in jobs["jobs"] if j["name"].startswith("Deploy"))
    # 3. that job object, unchanged, is accepted by the validator that checkout.advance runs at deploy-success
    assert validate(deploy_job) == (True, "")
    # the whole object, JSON round-tripped as an MCP caller passes it, is accepted too
    assert validate(json.loads(json.dumps(deploy_job))) == (True, "")


def test_a_job_that_is_not_finished_is_given_as_it_is_and_the_live_validator_refuses_it():
    checkout = _load_checkout_function()
    gh = FakeGitHub()
    gh.add(f"{API}/repos/{GATE}/actions/runs/900/jobs", {"total_count": 1, "jobs": [job(2, "Deploy → v4-gamma", status="in_progress", conclusion=None)]})
    gh.add(f"{API}/repos/{GATE}/actions/runs/900", run(900, status="in_progress", conclusion=None))
    status, body = call("run_jobs", {"run_id": "900"}, gh)
    ok, why = checkout._validate_github_actions_deploy_evidence(body["jobs"][0])
    assert ok is False and "required fields" in why  # the read does not dress an unfinished job up as evidence


@pytest.mark.parametrize("ref", ["refs/heads/main", "heads/main", "tags/v1"])
def test_run_list_refuses_a_qualified_ref(ref):
    gh = FakeGitHub()
    status, body = call("run_list", {"ref": ref}, gh)
    assert status == 400 and body["error"]["code"] == "INVALID_INPUT" and "bare branch or tag name" in body["error"]["message"] and not gh.calls
