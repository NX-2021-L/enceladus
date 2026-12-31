"""ENC-TSK-T66-0U: no code the desk modules can raise reaches the agent as INTERNAL_ERROR.

The first half of the MCP-only walk on gamma found github.deploy.lambda answering INTERNAL_ERROR 404 for a wrong job and
for a function that was not deployed: the read client keeps a code only if it is in its table of refusals, and the
codes of desk_lambda.py were not. This test reads the source of every desk module, takes every code it raises, and
checks that each is in the table its answers go through, with a rule and a next step, and that a route answering with
it comes back with the same code.

Modules, and the table their codes go through:
  github_integration/desk_reads.py, desk_lambda.py      -> mcp_server.code_read._REFUSALS (the read client)
  checkout_service/desk_writes.py, desk_runs.py, desk_commit.py -> mcp_server.desk_write tables (the write client)
  checkout_service/web_verify.py                         -> the route's own envelope (checked in its own test file)
"""
import re
import sys
from pathlib import Path

import pytest

SERVER_DIR = Path(__file__).resolve().parent
LAMBDA = SERVER_DIR.parents[1] / "backend" / "lambda"
for p in (str(SERVER_DIR), str(LAMBDA / "shared_layer" / "python")):
    if p not in sys.path:
        sys.path.append(p)

from mcp_server import code_read, desk_read, desk_runs, desk_train, desk_write  # noqa: E402,F401

CODE = r'"([A-Z][A-Z0-9_]{3,})"'


def raised_codes(path, patterns):
    text = path.read_text(encoding="utf-8")
    out = set()
    for pattern in patterns:
        out |= set(re.findall(pattern, text))
    return out


READ_MODULES = {
    "desk_reads.py": LAMBDA / "github_integration" / "desk_reads.py",
    "desk_lambda.py": LAMBDA / "github_integration" / "desk_lambda.py",
}
WRITE_MODULES = {
    "desk_writes.py": LAMBDA / "checkout_service" / "desk_writes.py",
    "desk_runs.py": LAMBDA / "checkout_service" / "desk_runs.py",
    "desk_commit.py": LAMBDA / "checkout_service" / "desk_commit.py",
}
PATTERNS = [
    r"DeskError\(\s*\d+,\s*" + CODE,
    r"DeskWriteError\(\s*\d+,\s*" + CODE,
    r"_fail\(\s*\d+,\s*" + CODE,
    r'"code":\s*' + CODE,
]


def read_codes():
    return sorted({(name, c) for name, path in READ_MODULES.items() for c in raised_codes(path, PATTERNS)})


def write_codes():
    return sorted({(name, c) for name, path in WRITE_MODULES.items() for c in raised_codes(path, PATTERNS)})


def test_the_scan_finds_the_codes_it_is_meant_to():
    codes = {c for _, c in read_codes()}
    assert {"FUNCTION_NOT_IN_DEPLOY", "NO_VERSION_IN_LOG", "JOB_NOT_GREEN", "NOT_FOUND", "UPSTREAM_GITHUB"} <= codes
    wcodes = {c for _, c in write_codes()}
    assert {"HEAD_MOVED", "CHECKOUT_REQUIRED"} <= wcodes
    assert len(codes) >= 20 and len(wcodes) >= 40


@pytest.mark.parametrize("module,code", read_codes())
def test_every_read_code_is_in_the_read_table_with_a_rule_and_a_step(module, code):
    assert code in code_read._REFUSALS, f"{module} raises {code}, which would reach the agent as INTERNAL_ERROR"
    rule, owner, step = code_read._REFUSALS[code]
    assert rule and owner in ("caller", "io", "platform") and step


@pytest.mark.parametrize("module,code", read_codes())
def test_a_route_answering_with_the_code_comes_back_with_the_same_code(module, code):
    if code == "INTERNAL_ERROR":
        pytest.skip("the fallback itself")
    body = {"success": False, "error": {"code": code, "message": f"the route says {code}"}}
    client = desk_read.DeskReadClient(fetch=lambda path, query, timeout: (409, body))
    out = client.read("github.run.jobs", {"repo": "NX-2021-L/enceladus", "run_id": 5})
    assert out.get("success") is not True
    err = out.get("error") or {}
    assert (err.get("code") or out.get("code")) == code, out
    assert "INTERNAL_ERROR" not in str(out)


@pytest.mark.parametrize("module,code", write_codes())
def test_every_write_code_has_its_own_words_not_the_default(module, code):
    in_tables = code in desk_write._REFUSALS or code in desk_write._COMMIT_REFUSALS
    assert in_tables, f"{module} raises {code}, which would be worded as the generic DESK_WRITE_ERROR"


@pytest.mark.parametrize("module,code", write_codes())
def test_a_write_refusal_keeps_its_code(module, code):
    details = {"action": "github.commit.create"} if code in desk_write._COMMIT_REFUSALS else {}
    exc = desk_write.refusal(409, code, "the route says no", **details)
    assert exc.code == code


def test_the_function_not_in_deploy_words_name_the_deploy_job():
    rule, owner, step = code_read._REFUSALS["FUNCTION_NOT_IN_DEPLOY"]
    assert 'starts with "Deploy"' in step and "github.run.jobs" in step


# ENC-TSK-V53: desk_train.py answers through mcp_server.desk_train, whose table comes first and the shared one after it.
TRAIN_MODULE = LAMBDA / "checkout_service" / "desk_train.py"


def train_codes():
    return sorted(raised_codes(TRAIN_MODULE, PATTERNS + [r"refuse\(\s*" + CODE, r"(?m)^    " + CODE + r": \(\d+,"]))


def test_the_scan_finds_the_train_codes():
    assert {"TRAIN_BASE_MOVED", "UNRECORDED_MERGE_ON_BASE", "NOT_CONDUCTOR", "DESK_INTERNAL", "GITHUB_UNAVAILABLE"} <= set(train_codes())
    assert len(train_codes()) >= 45


@pytest.mark.parametrize("code", train_codes())
def test_every_train_code_has_its_own_rule_owner_and_step(code):
    assert code in desk_train._TRAIN_REFUSALS or code in desk_write._REFUSALS, f"{code} would be worded as the generic DESK_WRITE_ERROR"
    rule, owner, step = desk_train.rule_of(code)
    assert rule and owner in ("caller", "io", "platform") and step


def test_no_train_wording_is_left_for_a_code_no_route_raises():
    own = set(desk_train._TRAIN_REFUSALS) - {"WRITE_OUTCOME_UNKNOWN", "NOT_FOUND"}
    assert own <= set(train_codes()), own - set(train_codes())
