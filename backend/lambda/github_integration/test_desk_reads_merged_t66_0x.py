"""test_desk_reads_merged_t66_0x.py -- ENC-TSK-T66-0X: github.pr.status says whether, when and as what a pull request was merged.

checkout.advance to merged-main takes pr_id and merged_at; an agent whose pull request somebody else merged had to guess
merged_at. github.pr.status now returns merged, merged_at and merge_commit_sha exactly as GitHub gives them, and null when the
pull request is not merged (for an open pull request GitHub's merge_commit_sha is a TEST merge, which is not a merge, so it
is not passed on). github.pr.list gains merged from the list call it already makes, at no extra call. Fake GitHub: no network,
no credential, no AWS.
"""
from __future__ import annotations

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))
os.environ.setdefault("GITHUB_APP_ID", "12345")
os.environ.setdefault("GITHUB_INSTALLATION_ID", "67890")

from test_desk_reads_runs_t66_0r import API, GATE, FakeGitHub, call  # noqa: E402

SHA = "a" * 40
MERGE_SHA = "b" * 40
TEST_MERGE_SHA = "c" * 40
MERGED_AT = "2026-12-23T11:59:03Z"


def pr(**over):
    base = {"number": 7, "state": "open", "draft": False, "merged": False, "merged_at": None, "merge_commit_sha": TEST_MERGE_SHA,
            "mergeable": True, "mergeable_state": "clean", "title": "ENC-TSK-T66-0X: x", "html_url": "https://github.com/o/r/pull/7",
            "head": {"ref": "agent/x", "sha": SHA}, "base": {"ref": "v4/main"}}
    base.update(over)
    return base


def world(body):
    gh = FakeGitHub()
    gh.add(f"{API}/repos/{GATE}/pulls/7", body)
    gh.add(f"{API}/repos/{GATE}/actions/runs", {"total_count": 0, "workflow_runs": []})
    return gh


def test_a_merged_pull_request_says_when_and_as_what_it_was_merged_exactly_as_github_gives_it():
    gh = world(pr(state="closed", merged=True, merged_at=MERGED_AT, merge_commit_sha=MERGE_SHA))
    status, out = call("pr_status", {"number": "7"}, gh)
    assert status == 200
    assert out["merged"] is True and out["merged_at"] == MERGED_AT and out["merge_commit_sha"] == MERGE_SHA
    assert out["state"] == "merged"  # unchanged


def test_an_open_pull_request_is_not_merged_and_github_s_test_merge_commit_is_not_passed_on():
    status, out = call("pr_status", {"number": "7"}, world(pr()))
    assert status == 200
    assert out["merged"] is False and out["merged_at"] is None and out["merge_commit_sha"] is None
    assert out["state"] == "open"
    assert TEST_MERGE_SHA not in str(out)


def test_a_pull_request_closed_without_a_merge_is_not_merged_either():
    gh = world(pr(state="closed", merged=False, merged_at=None, merge_commit_sha=TEST_MERGE_SHA))
    status, out = call("pr_status", {"number": "7"}, gh)
    assert status == 200 and out["state"] == "closed"
    assert out["merged"] is False and out["merged_at"] is None and out["merge_commit_sha"] is None


def test_a_merged_flag_missing_from_the_answer_is_false_not_a_guess():
    body = pr()
    del body["merged"]
    status, out = call("pr_status", {"number": "7"}, world(body))
    assert status == 200 and out["merged"] is False and out["merged_at"] is None


def test_the_merge_fields_cost_no_extra_github_call_and_the_rest_of_the_answer_is_unchanged():
    gh = world(pr(state="closed", merged=True, merged_at=MERGED_AT, merge_commit_sha=MERGE_SHA))
    _status, out = call("pr_status", {"number": "7"}, gh)
    assert [p for p in gh.paths() if "/pulls/7" in p and "/reviews" not in p] == [f"/repos/{GATE}/pulls/7"]
    assert not any("/reviews" in p for p in gh.paths())
    for key in ("repo", "number", "state", "draft", "base", "head", "mergeable", "mergeable_state", "behind", "url", "linked_task",
                "runs", "latest_by_workflow", "runs_total", "runs_complete", "content_withheld"):
        assert key in out, key


@pytest.mark.parametrize("merged_at,expect", [(None, False), (MERGED_AT, True)])
def test_pr_list_carries_merged_from_the_call_it_already_makes(merged_at, expect):
    gh = FakeGitHub()
    gh.add(f"{API}/repos/{GATE}/pulls?state=open", [pr(merged_at=merged_at)])
    status, out = call("pr_list", {}, gh)
    assert status == 200 and out["pull_requests"][0]["merged"] is expect
    assert sum(1 for p in gh.paths() if "/pulls" in p) == 1  # one call: no per-PR lookup
