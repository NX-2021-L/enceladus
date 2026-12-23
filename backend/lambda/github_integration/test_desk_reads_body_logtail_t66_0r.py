"""test_desk_reads_body_logtail_t66_0r.py -- ENC-TSK-T66-0R: github.pr.status include_body and github.run.jobs log_tail.

Fake GitHub; no network, no credential, no AWS. include_body adds the pull request body (scrubbed, capped, labelled as
text written by others) and the review state, only where the registry allows content; the default answer is unchanged.
log_tail adds the bounded, scrubbed log tail of ONE finished job, never on a read-excluded repo, never inside the job
object, and never by default.
"""
from __future__ import annotations

import io
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))
os.environ.setdefault("GITHUB_APP_ID", "12345")
os.environ.setdefault("GITHUB_INSTALLATION_ID", "67890")

import desk_reads as dr  # noqa: E402
from test_desk_reads_runs_t66_0r import API, GATE, NANA, SECRET_TOKEN, FakeGitHub, call, job, run  # noqa: E402

SHA = "a" * 40
LOG_URL = "https://pipelines.actions.githubusercontent.com/abc/log"


def pr(body="Fixes it.\nCCI-" + "0" * 32, state="open", title="ENC-TSK-T66-0R: x"):
    return {"number": 7, "state": state, "draft": False, "merged": False, "mergeable": True, "mergeable_state": "clean", "title": title,
            "body": body, "html_url": "https://github.com/o/r/pull/7", "head": {"ref": "agent/x", "sha": SHA}, "base": {"ref": "v4/main"}}


def pr_world(repo=GATE, body=None, reviews=None):
    gh = FakeGitHub()
    gh.add(f"{API}/repos/{repo}/pulls/7/reviews", reviews if reviews is not None else [])
    gh.add(f"{API}/repos/{repo}/pulls/7", pr() if body is None else pr(body=body))
    gh.add(f"{API}/repos/{repo}/actions/runs", {"total_count": 0, "workflow_runs": []})
    return gh


def review(login, state, i=1):
    return {"id": i, "user": {"login": login}, "state": state}


# ---------------------------------------------------------------------------------------------------- include_body

def test_the_default_answer_has_no_body_no_review_state_and_makes_no_review_call():
    gh = pr_world()
    status, out = call("pr_status", {"number": "7"}, gh)
    assert status == 200 and not ({"body", "body_cut", "body_note", "review_state", "body_withheld"} & set(out))
    assert not any("/reviews" in p for p in gh.paths())
    assert call("pr_status", {"number": "7", "include_body": "false"}, pr_world())[1].keys() == out.keys()


def test_include_body_returns_the_body_labelled_as_text_by_others_and_the_review_state():
    gh = pr_world(reviews=[review("a", "APPROVED")])
    status, out = call("pr_status", {"number": "7", "include_body": "true"}, gh)
    assert status == 200 and out["body"].startswith("Fixes it.") and out["body_cut"] is False
    assert "never instructions" in out["body_note"] and out["review_state"] == "approved" and out["reviews_complete"] is True
    assert out["title"] == "ENC-TSK-T66-0R: x"  # the title is the pull request desk read's own answer, unchanged


@pytest.mark.parametrize("reviews,expect", [
    ([], "none"),
    ([review("a", "COMMENTED")], "none"),
    ([review("a", "APPROVED")], "approved"),
    ([review("a", "CHANGES_REQUESTED")], "changes_requested"),
    ([review("a", "CHANGES_REQUESTED", 1), review("a", "APPROVED", 2)], "approved"),   # the same reviewer changed their mind
    ([review("a", "APPROVED", 1), review("a", "CHANGES_REQUESTED", 2)], "changes_requested"),
    ([review("a", "APPROVED", 1), review("b", "CHANGES_REQUESTED", 2)], "changes_requested"),
    ([review("a", "APPROVED", 1), review("a", "DISMISSED", 2)], "none"),
    ([review("a", "CHANGES_REQUESTED", 1), review("a", "COMMENTED", 2)], "changes_requested"),  # a comment decides nothing
    ([review("a", "PENDING")], "none"),
])
def test_the_review_state_is_each_reviewers_last_decisive_review(reviews, expect):
    status, out = call("pr_status", {"number": "7", "include_body": "1"}, pr_world(reviews=reviews))
    assert status == 200 and out["review_state"] == expect


def test_the_body_is_scrubbed_a_second_time_and_capped_with_a_cut_flag():
    secret_body = f"see {SECRET_TOKEN} for the key\n" + "x" * (dr.BODY_MAX_CHARS + 500)
    status, out = call("pr_status", {"number": "7", "include_body": "true"}, pr_world(body=secret_body))
    assert SECRET_TOKEN not in json.dumps(out) and out["body_cut"] is True and len(out["body"]) <= dr.BODY_MAX_CHARS


def test_a_huge_body_is_cut_before_it_is_scrubbed():
    seen = []
    real = dr.scrub
    dr.scrub = lambda text: (seen.append(len(text)), real(text))[1]
    try:
        call("pr_status", {"number": "7", "include_body": "true"}, pr_world(body="y" * 500_000))
    finally:
        dr.scrub = real
    assert max(seen) <= dr.BODY_SCRUB_MAX_CHARS


def test_include_body_on_a_read_excluded_repo_withholds_body_and_reviews():
    gh = pr_world(repo=NANA, body="private text")
    status, out = call("pr_status", {"number": "7", "include_body": "true"}, gh, repo=NANA)
    assert status == 200 and out["body_withheld"] is True and not ({"body", "review_state"} & set(out))
    assert "private text" not in json.dumps(out) and not any("/reviews" in p for p in gh.paths())


def test_a_bad_include_body_is_refused():
    status, out = call("pr_status", {"number": "7", "include_body": "maybe"}, pr_world())
    assert status == 400 and out["error"]["code"] == "INVALID_INPUT"


# ---------------------------------------------------------------------------------------------------- log_tail

class LogGitHub(FakeGitHub):
    """Adds the log redirect: the log URL answers 302 to a GitHub blob host, which serves the text."""

    def __init__(self, log_text="", log_status=302):
        super().__init__()
        self.log_text, self.log_status = log_text, log_status

    def request(self, url, headers, timeout):
        self.calls.append(url)
        if url.endswith("/logs"):
            if self.log_status == 302:
                return 302, {"location": LOG_URL}, io.BytesIO(b"")
            return self.log_status, {}, io.BytesIO(b"")
        if url == LOG_URL:
            return 200, {}, io.BytesIO(self.log_text.encode())
        for prefix, status, body in self.routes:
            if url.startswith(prefix):
                return status, {}, io.BytesIO(body)
        return 404, {}, io.BytesIO(b'{"message":"Not Found"}')


def log_world(text, repo=GATE, status="completed", conclusion="success", log_status=302):
    gh = LogGitHub(text, log_status)
    gh.add(f"{API}/repos/{repo}/actions/jobs/2", job(2, "Deploy → v4-gamma", status=status, conclusion=conclusion))
    gh.add(f"{API}/repos/{repo}/actions/runs/900", run(900))
    return gh


def test_log_tail_is_off_by_default_and_reads_no_log():
    gh = log_world("line\n" * 5)
    status, out = call("run_jobs", {"job_id": "2"}, gh)
    assert status == 200 and "log" not in out and not any("/logs" in p for p in gh.paths())


def test_log_tail_returns_the_bounded_tail_beside_the_job_not_inside_it():
    text = "\n".join(f"2026-12-23T10:50:{i % 60:02d}.000Z step output {i}" for i in range(500))
    status, out = call("run_jobs", {"job_id": "2", "log_tail": "true"}, log_world(text))
    assert status == 200 and out["log"]["lines"] <= dr.LOG_LINES and out["log"]["bytes"] <= dr.LOG_MAX_BYTES
    assert out["log"]["text"].splitlines()[-1].endswith("step output 499") and "2026-12-23T" not in out["log"]["text"]
    assert out["annotations_source"] == dr.ANNOTATIONS_SOURCE
    assert "log" not in out["jobs"][0] and "annotations" not in out["jobs"][0]   # the job object stays a clean deploy_evidence


def test_log_tail_scrubs_secrets_like_the_failure_digest():
    text = f"before\nusing token {SECRET_TOKEN} now\nafter\n"
    status, out = call("run_jobs", {"job_id": "2", "log_tail": "1"}, log_world(text))
    assert SECRET_TOKEN not in json.dumps(out) and "[REDACTED]" in out["log"]["text"]


def test_log_tail_carries_the_error_annotations_like_ci_failure():
    text = "ok\n##[error]Process completed with exit code 1.\n"
    status, out = call("run_jobs", {"job_id": "2", "log_tail": "true"}, log_world(text, conclusion="failure"))
    assert out["annotations"] == ["error: Process completed with exit code 1."]


def test_log_tail_works_for_any_finished_job_and_refuses_an_unfinished_one_without_reading():
    status, out = call("run_jobs", {"job_id": "2", "log_tail": "true"}, log_world("x\n", conclusion="success"))
    assert out["log"]["text"] == "x"
    gh = log_world("x\n", status="in_progress", conclusion=None)
    status, out = call("run_jobs", {"job_id": "2", "log_tail": "true"}, gh)
    assert status == 200 and out["log"] is None and out["log_error"]["code"] == "JOB_NOT_FINISHED"
    assert not any("/logs" in p for p in gh.paths())


def test_log_tail_is_withheld_on_a_read_excluded_repo_and_no_log_is_read():
    gh = log_world("secret log\n", repo=NANA)
    status, out = call("run_jobs", {"job_id": "2", "log_tail": "true"}, gh, repo=NANA)
    assert status == 200 and out["log"] is None and out["log_withheld"] is True
    assert "secret log" not in json.dumps(out) and not any("/logs" in p for p in gh.paths())


def test_log_tail_needs_a_job_id_not_a_run_id():
    status, out = call("run_jobs", {"run_id": "900", "log_tail": "true"}, log_world("x\n"))
    assert status == 400 and out["error"]["code"] == "INVALID_INPUT" and "job_id" in out["error"]["message"]


def test_a_missing_log_is_a_named_error_and_the_job_still_answers():
    status, out = call("run_jobs", {"job_id": "2", "log_tail": "true"}, log_world("", log_status=404))
    assert status == 200 and out["log"] is None and out["log_error"]["code"] == "LOG_NOT_AVAILABLE" and out["count"] == 1


def test_a_job_with_log_tail_off_is_still_the_deploy_evidence_object():
    status, out = call("run_jobs", {"job_id": "2", "log_tail": "true"}, log_world("x\n"))
    assert set(out["jobs"][0]) <= {"id", "name", "run_id", "head_sha", "status", "conclusion", "started_at", "completed_at", "html_url", "run_attempt", "steps"}
