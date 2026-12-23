"""test_desk_deploy_lambda_t66_0p.py -- ENC-TSK-T66-0P (lane D, G1): github.deploy.lambda through the desk handler.

A fake GitHub: no network, no credential, no AWS. The job log goes through the real redirect check and the real
streaming read; the evidence it gives passes the checkout service's own deploy-success validator unchanged.
"""
from __future__ import annotations

import importlib.util
import io
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CHECKOUT = os.path.join(HERE, "..", "checkout_service")
sys.path.insert(0, HERE)
sys.path.insert(0, CHECKOUT)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))
os.environ.setdefault("GITHUB_APP_ID", "12345")
os.environ.setdefault("GITHUB_INSTALLATION_ID", "67890")

import desk_reads as dr  # noqa: E402
from enceladus_shared import code_repos  # noqa: E402

GATE = "NX-2021-L/enceladus"
NANA = "NX-2021-L/nana"
INTERNAL = {"auth_mode": "internal-key"}
TOKEN = "ghs_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
API = "https://api.github.com"
LOGS = "https://pipelines.actions.githubusercontent.com/signed/log.txt"
FN = "enceladus-checkout-service-gamma"
LOG = (
    "2026-12-23T10:46:17.7142218Z   + enceladus-checkout-service-gamma \u2192 live:716 (direct)\n"
    "2026-12-23T10:49:00.7858363Z   OK enceladus-checkout-service-gamma: LastModified=2026-12-23T10:46:06.000+0000\n"
).encode("utf-8")

_spec = importlib.util.spec_from_file_location("checkout_service_for_g1b", os.path.join(CHECKOUT, "lambda_function.py"))
checkout_service = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = checkout_service
_spec.loader.exec_module(checkout_service)


def _registry():
    return code_repos.build_registry([
        {"project_id": "enceladus", "code_repos": [{"repo": GATE, "read_class": "readable", "write": True, "default_ref": "v4/main"}]},
        {"project_id": "mom", "code_repos": [{"repo": NANA, "read_class": "excluded", "write": True, "tied_to_other_people": True}]},
    ])


class FakeGitHub:
    def __init__(self, *, job=None, run=None, default_branch="main", log=LOG, log_status=200, redirect=LOGS):
        self.job = job or {"id": 5, "run_id": 900, "status": "completed", "conclusion": "success"}
        self.run = run or {"id": 900, "path": ".github/workflows/_deploy.yml@refs/heads/v4/main", "event": "push",
                           "head_branch": "v4/main", "head_sha": "c" * 40, "head_repository": {"full_name": GATE}}
        self.default_branch = default_branch
        self.log = log
        self.log_status = log_status
        self.redirect = redirect
        self.calls = []
        self.headers_seen = []

    def request(self, url, headers, timeout):
        self.calls.append(url)
        self.headers_seen.append((url, dict(headers)))
        if url.startswith(f"{API}/repos/{GATE}/actions/jobs/5/logs"):
            return 302, {"location": self.redirect}, io.BytesIO(b"")
        if url == LOGS:
            return self.log_status, {}, io.BytesIO(self.log)
        if url.startswith(f"{API}/repos/{GATE}/actions/jobs/5"):
            return 200, {}, io.BytesIO(json.dumps(self.job).encode())
        if url.startswith(f"{API}/repos/{GATE}/actions/runs/900"):
            return 200, {}, io.BytesIO(json.dumps(self.run).encode())
        if url == f"{API}/repos/{GATE}":
            return 200, {}, io.BytesIO(json.dumps({"default_branch": self.default_branch}).encode())
        return 404, {}, io.BytesIO(b'{"message":"Not Found"}')


def call(gh, query=None, *, repo=GATE):
    q = {"repo": repo, "job_id": "5", "function_name": FN}
    q.update(query or {})
    return dr.handle("lambda_deploy", q, INTERNAL, mint=lambda bare: TOKEN, registry=_registry(), code_repos=code_repos,
                     gate_repo=GATE, transport=gh, api_base=API)


def test_the_evidence_comes_back_and_passes_the_real_validator():
    gh = FakeGitHub()
    status, body = call(gh)
    assert status == 200, body
    ev = body["lambda_deploy_evidence"]
    assert ev == {"function_name": FN, "version": "716", "updated_at": "2026-12-23T10:46:06+00:00", "status": "Success"}
    assert checkout_service._validate_lambda_deploy_evidence(ev)[0] is True
    assert (body["head_sha"], body["run_id"], body["job_id"], body["environment"]) == ("c" * 40, 900, 5, "v4-gamma")


def test_the_token_goes_to_github_only_and_the_log_host_is_checked():
    gh = FakeGitHub()
    call(gh)
    for url, headers in gh.headers_seen:
        if url == LOGS:
            assert "Authorization" not in headers and TOKEN not in json.dumps(headers)
    status, body = call(FakeGitHub(redirect="https://evil.example.net/log.txt"))
    assert status == 502 and body["error"]["code"] == "UPSTREAM_GITHUB"


def test_the_repos_production_branch_is_accepted_too():
    gh = FakeGitHub(default_branch="main", run={"id": 900, "path": ".github/workflows/_deploy.yml@refs/heads/main",
                                                "event": "workflow_dispatch", "head_branch": "main", "head_sha": "d" * 40,
                                                "head_repository": {"full_name": GATE}})
    assert call(gh)[0] == 200


def test_a_branch_run_a_fork_run_and_another_workflow_are_refused():
    base = {"id": 900, "path": ".github/workflows/_deploy.yml@refs/heads/x", "event": "push", "head_branch": "agent/x",
            "head_sha": "e" * 40, "head_repository": {"full_name": GATE}}
    assert call(FakeGitHub(run=base)) [1]["error"]["code"] == "BRANCH_NOT_ALLOWED"
    assert call(FakeGitHub(run={**base, "head_branch": "v4/main", "head_repository": {"full_name": "evil/enceladus"}}))[1]["error"]["code"] == "RUN_FROM_A_FORK"
    assert call(FakeGitHub(run={**base, "head_branch": "v4/main", "path": ".github/workflows/ci.yml@refs/heads/v4/main"}))[1]["error"]["code"] == "NO_LAMBDA_SOURCE"


def test_a_job_that_is_not_green_and_a_function_that_is_not_in_it():
    assert call(FakeGitHub(job={"id": 5, "run_id": 900, "status": "completed", "conclusion": "failure"}))[1]["error"]["code"] == "JOB_NOT_GREEN"
    status, body = call(FakeGitHub(), {"function_name": "enceladus-other-gamma"})
    assert (status, body["error"]["code"]) == (404, "FUNCTION_NOT_IN_DEPLOY")


def test_the_answer_carries_no_log_text():
    status, body = call(FakeGitHub())
    text = json.dumps(body)
    assert "LastModified" not in text and "(direct)" not in text and TOKEN not in text


def test_bad_input_and_a_read_excluded_repo():
    assert call(FakeGitHub(), {"job_id": "0"})[0] == 400
    assert call(FakeGitHub(), {"job_id": ""})[0] == 400
    assert call(FakeGitHub(), {"function_name": ""})[1]["error"]["code"] == "INVALID_INPUT"
    status, body = call(FakeGitHub(), repo=NANA)
    assert status in (403, 404) or body["error"]["code"] == "CONTENT_WITHHELD"


def test_only_internal_callers():
    status, body = dr.handle("lambda_deploy", {"repo": GATE, "job_id": "5", "function_name": FN}, {"auth_mode": "cognito"},
                             mint=lambda b: TOKEN, registry=_registry(), code_repos=code_repos, gate_repo=GATE,
                             transport=FakeGitHub(), api_base=API)
    assert status == 403


def test_the_route_is_in_the_handlers_route_table():
    assert "lambda_deploy" in dr.ROUTES
    text = open(os.path.join(HERE, "lambda_function.py"), encoding="utf-8").read()
    assert '("/github/deploy/lambda", "lambda_deploy")' in text


def test_desk_lambda_is_in_the_function_package_which_imports_it_lazily():
    """desk_reads imports desk_lambda inside the read, so a package without the file would fail only at the first
    call. The build copies the function directory whole (rsync, minus caches) plus .build_extras: assemble that
    package the same way, without the tests, and import from it."""
    import shutil
    import subprocess
    import tempfile

    extras = open(os.path.join(HERE, ".build_extras"), encoding="utf-8").read()
    assert "desk_lambda" not in extras  # not needed there: the directory is copied whole
    with tempfile.TemporaryDirectory() as tmp:
        for name in os.listdir(HERE):
            src = os.path.join(HERE, name)
            if os.path.isfile(src) and name.endswith(".py") and not name.startswith("test_"):
                shutil.copy(src, tmp)
        assert os.path.exists(os.path.join(tmp, "desk_lambda.py"))
        shared = os.path.join(HERE, "..", "shared_layer", "python", "enceladus_shared")
        os.makedirs(os.path.join(tmp, "enceladus_shared"))
        for name in ("__init__.py", "aws_clients.py", "github_app_auth.py", "code_repos.py"):
            shutil.copy(os.path.join(shared, name), os.path.join(tmp, "enceladus_shared", name))
        code = (
            "import sys; sys.path.insert(0, sys.argv[1])\n"
            "import desk_reads, desk_lambda\n"
            "assert 'lambda_deploy' in desk_reads.ROUTES\n"
            "print(desk_lambda.environment_of('x-gamma'))\n"
        )
        done = subprocess.run([sys.executable, "-I", "-c", code, tmp], cwd=tmp, capture_output=True, text=True,
                              env={"PATH": os.environ.get("PATH", "")})
        assert done.returncode == 0, done.stderr
        assert done.stdout.strip() == "v4-gamma"
