"""ENC-TSK-T66-0P (lane D, G1): github.deploy.lambda on the MCP surface. A thin client of GET /api/v1/github/deploy/lambda.

No network: the fetch is a fake. Held here: the argument rules before any call, nothing else reaches the route, the
route's refusals come back with their own codes, and the answer is not changed on the way.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

SERVER_DIR = Path(__file__).resolve().parent
SHARED = SERVER_DIR.parents[1] / "backend" / "lambda" / "shared_layer" / "python"
for p in (str(SERVER_DIR), str(SHARED)):
    if p not in sys.path:
        sys.path.append(p)

from mcp_server import desk_read as drd  # noqa: E402
from mcp_server.actions import ActionFeatureFlags, build_action_registries  # noqa: E402

REPO = "NX-2021-L/enceladus"
FN = "enceladus-checkout-service-gamma"
EVIDENCE = {"function_name": FN, "version": "716", "updated_at": "2026-12-23T10:46:06+00:00", "status": "Success"}


class Fetch:
    def __init__(self, answer=None):
        self.calls = []
        self.answer = answer if answer is not None else (200, {"success": True, "repo": REPO, "lambda_deploy_evidence": EVIDENCE, "run_id": 900, "job_id": 5})

    def __call__(self, path, query, timeout):
        self.calls.append((path, dict(query), timeout))
        return self.answer


def read(args, fetch=None):
    fetch = fetch or Fetch()
    return drd.DeskReadClient(fetch=fetch).read("github.deploy.lambda", args), fetch


def test_the_action_is_registered_read_only_under_search():
    search, _, _ = build_action_registries(ActionFeatureFlags(True, True, True, True, True))
    entry = search["github.deploy.lambda"]
    assert entry["tool"] == "github_deploy_lambda"
    assert entry["annotations"]["readOnlyHint"] is True
    assert "github.deploy.lambda" in drd.DESK_ACTIONS


def test_the_call_goes_to_the_route_with_exactly_three_values():
    out, fetch = read({"repo": REPO, "job_id": 5, "function_name": f" {FN} "})
    assert fetch.calls == [("/deploy/lambda", {"repo": REPO, "job_id": "5", "function_name": FN}, 26.0)]
    assert out["lambda_deploy_evidence"] == EVIDENCE and out["success"] is True


@pytest.mark.parametrize("args", [
    {"repo": REPO, "function_name": FN},
    {"repo": REPO, "job_id": 0, "function_name": FN},
    {"repo": REPO, "job_id": -3, "function_name": FN},
    {"repo": REPO, "job_id": "abc", "function_name": FN},
    {"repo": REPO, "job_id": True, "function_name": FN},
    {"repo": REPO, "job_id": 5},
    {"repo": REPO, "job_id": 5, "function_name": ""},
    {"repo": REPO, "job_id": 5, "function_name": "a b"},
    {"repo": REPO, "job_id": 5, "function_name": "../x"},
    {"repo": REPO, "job_id": 5, "function_name": "x" * 200},
    {"repo": REPO, "job_id": 5, "function_name": 7},
    {"job_id": 5, "function_name": FN},
    {"repo": "not a repo", "job_id": 5, "function_name": FN},
])
def test_bad_arguments_are_refused_before_any_call(args):
    out, fetch = read(args)
    assert out.get("success") is not True and fetch.calls == []


def test_an_argument_the_action_does_not_know_is_refused_with_a_hint():
    out, fetch = read({"repo": REPO, "job_id": 5, "function_name": FN, "log_tail": True})
    assert out.get("success") is not True and fetch.calls == []


@pytest.mark.parametrize("code,status", [
    ("NO_LAMBDA_SOURCE", 403), ("JOB_NOT_GREEN", 409), ("BRANCH_NOT_ALLOWED", 403), ("FUNCTION_NOT_IN_DEPLOY", 404),
    ("NO_VERSION_IN_LOG", 409), ("AMBIGUOUS_VERSION", 409), ("CONTENT_WITHHELD", 403),
])
def test_the_routes_refusals_come_back_with_their_own_code(code, status):
    fetch = Fetch((status, {"success": False, "error": {"code": code, "message": f"the route says {code}"}}))
    out, _ = read({"repo": REPO, "job_id": 5, "function_name": FN}, fetch)
    text = str(out)
    assert out.get("success") is not True
    assert code in text
