"""ENC-TSK-V39-0D: checks that cannot pass on gamma are reported as what they are.

The list lives in gamma_expected_differences.json; gamma_uat_suite reads it and
reports fail, expected difference or not applicable.
"""
from __future__ import annotations

import contextlib
import io
from unittest.mock import patch

import gamma_expectations
import gamma_uat_suite as suite


def test_list_loads_and_every_entry_is_complete():
    listed = gamma_expectations.load()

    assert listed["version"] and listed["date"]
    assert listed["brief_document_id"] == "DOC-02E97CA634C6"
    assert listed["contract_document_id"] == "DOC-B5453EF7F96F"
    ids = [entry["id"] for entry in listed["checks"]]
    assert len(ids) == len(set(ids)) == 6
    for entry in listed["checks"]:
        assert entry["result"] in ("expected_difference", "not_applicable")
        assert entry["title"] and entry["reason"] and entry["contract_item"]


def test_listed_failure_is_relabelled_on_gamma_only():
    classify = gamma_expectations.classify

    assert classify("changelog-entries", "gamma", "fail") == "expected_difference"
    assert classify("gds-algorithms", "gamma", "fail") == "not_applicable"
    assert classify("changelog-entries", "production", "fail") == "fail"
    assert classify("changelog-entries", "gamma", "pass") == "pass"
    assert classify("changelog-entries", "gamma", "skip") == "skip"
    assert classify("not-listed", "gamma", "fail") == "fail"
    assert classify("", "gamma", "fail") == "fail"


def _run(env, table_count, failing=()):
    """Run the suite's service checks with every outside call replaced."""
    def aws(args, timeout=30):
        return {"Count": table_count}

    def stub(name):
        def check(*_args):
            return suite.CheckResult(name, "fail" if name in failing else "pass")
        return check

    names = {
        "check_codesize": "CodeSize sentinel",
        "check_architecture_parity": "Architecture parity",
        "check_lambda_invoke": "Lambda invoke probe",
        "check_mcp_health": "MCP connection_health",
        "check_mcp_smoke": "MCP smoke tests",
        "check_pwa": "PWA validation",
        "check_api_routes": "API routes",
        "check_graph_health": "Graph index health",
    }
    patches = [patch.object(suite, fn, side_effect=stub(name)) for fn, name in names.items()]
    with contextlib.ExitStack() as stack, contextlib.redirect_stdout(io.StringIO()):
        for item in patches:
            stack.enter_context(item)
        stack.enter_context(patch.object(suite, "_aws_cli", side_effect=aws))
        stack.enter_context(patch.object(suite, "_get_function_names", return_value=[]))
        return suite.run_suite(env, {}, full_stack=True)


def _by_name(report):
    return {check.name: check for check in report.checks}


def test_empty_gamma_changelog_is_an_expected_difference_not_a_failure():
    report = _run("gamma", table_count=0)
    changelog = _by_name(report)["Changelog entries"]

    assert changelog.status == "expected_difference"
    assert "3.5" in changelog.details
    assert report.summary["failed"] == 0
    assert report.summary["expected_difference"] == 1


def test_gamma_report_names_the_checks_that_do_not_apply():
    report = _run("gamma", table_count=3)

    skipped = [check for check in report.checks if check.status == "not_applicable"]
    assert [check.check_id for check in skipped] == [
        "production-size-counts-latency",
        "same-id-for-gamma-made-records",
        "gds-algorithms",
        "production-traffic-shape",
    ]
    assert report.summary["not_applicable"] == 4
    assert _by_name(report)["Changelog entries"].status == "pass"


def test_an_unlisted_failure_on_gamma_stays_a_failure():
    report = _run("gamma", table_count=0, failing=("PWA validation",))

    assert _by_name(report)["PWA validation"].status == "fail"
    assert report.summary["failed"] == 1


def test_production_run_is_unchanged():
    report = _run("production", table_count=0)

    assert [check.name for check in report.checks] == [
        "CodeSize sentinel",
        "Architecture parity",
        "Lambda invoke probe",
        "MCP connection_health",
        "MCP smoke tests",
        "PWA validation",
        "API routes",
        "Graph index health",
    ]
    assert set(report.summary) == {"total", "passed", "failed", "skipped"}
