"""test_desk_reads_t65_0a.py -- ENC-TSK-T65-0A (BRD DOC-DAA271DB76AF 5.4, D-12, D-28, T-6, T-7).

The four pull request desk reads, with a fake GitHub: no network, no credential, no AWS.

Run: python3 -m pytest backend/lambda/github_integration/test_desk_reads_t65_0a.py -q
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import time
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))
os.environ.setdefault("GITHUB_APP_ID", "12345")
os.environ.setdefault("GITHUB_INSTALLATION_ID", "67890")

import desk_reads as dr  # noqa: E402
from enceladus_shared import code_repos  # noqa: E402

GATE = "NX-2021-L/enceladus"
FIN, NANA, RO, NONE = "NX-2021-L/finance", "NX-2021-L/nana", "NX-2021-L/closed-ro", "NX-2021-L/nowhere"
SHA = "a" * 40
INTERNAL = {"auth_mode": "internal-key"}
SECRET_TOKEN = "ghs_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


def _registry():
    return code_repos.build_registry([
        {"project_id": "enceladus", "code_repos": [{"repo": GATE, "read_class": "readable", "write": True}]},
        {"project_id": "finance", "code_repos": [{"repo": FIN, "read_class": "readable", "write": True}]},
        {"project_id": "mom", "code_repos": [{"repo": NANA, "read_class": "excluded", "write": True, "tied_to_other_people": True}]},
        {"project_id": "ro", "code_repos": [{"repo": RO, "read_class": "excluded", "write": False, "tied_to_other_people": True}]},
    ])


class FakeStream(io.BytesIO):
    pass


class FakeGitHub:
    """request(url, headers, timeout) -> (status, headers, stream). Routes match on the path prefix."""

    def __init__(self):
        self.routes = []   # (prefix, status, headers, body_bytes)
        self.calls = []    # (url, headers)

    def add(self, prefix, body=b"", status=200, headers=None):
        if not isinstance(body, (bytes, bytearray)):
            body = json.dumps(body).encode()
        self.routes.append((prefix, status, dict(headers or {}), bytes(body)))

    def request(self, url, headers, timeout):
        self.calls.append((url, dict(headers)))
        for prefix, status, hdrs, body in self.routes:
            if url.startswith(prefix):
                return status, hdrs, FakeStream(body)
        return 404, {}, FakeStream(b'{"message":"Not Found"}')

    def paths(self):
        return [u.split("api.github.com")[-1] for u, _ in self.calls]


API = "https://api.github.com"


def _call(route, query, gh, *, registry=None, claims=INTERNAL, mint=None, gate=GATE):
    minted = []

    def _mint(bare):
        minted.append(bare)
        return SECRET_TOKEN if mint is None else mint(bare)

    status, body = dr.handle(
        route, query, claims, mint=_mint, registry=_registry() if registry is None else registry,
        code_repos=code_repos, gate_repo=gate, transport=gh, api_base=API,
    )
    return status, body, minted


def _run(i, name, status="completed", conclusion="success", *, event="pull_request", created=None, number=1, attempt=1):
    return {"id": i, "name": name, "workflow_id": abs(hash(name)) % 100000, "event": event, "status": status,
            "conclusion": conclusion, "run_attempt": attempt, "run_number": number,
            "created_at": created or f"2026-12-23T01:00:{i % 60:02d}Z", "updated_at": created or f"2026-12-23T01:00:{i % 60:02d}Z",
            "html_url": f"https://github.com/o/r/actions/runs/{i}"}


def _pr(n=7, state="open", mergeable_state="clean", mergeable=True, title="ENC-TSK-T65-0A: desk reads",
        head_ref="agent/enc-tsk-t65-0a-desk-reads"):
    return {"number": n, "state": state, "merged": False, "draft": False, "title": title, "mergeable": mergeable,
            "mergeable_state": mergeable_state, "html_url": f"https://github.com/o/r/pull/{n}",
            "head": {"ref": head_ref, "sha": SHA}, "base": {"ref": "v4/main"}}


# ---------------------------------------------------------------------------
class ScrubTests(unittest.TestCase):
    def test_token_shaped_strings_are_removed(self):
        planted = {
            "classic pat": "ghp_" + "x" * 36,
            "installation token": SECRET_TOKEN,
            "stateless token": "ghs_" + "eyJ" + "hbGciOiJSUzI1NiJ9.eyJpYXQiOjE3.abcDEF-ghi_JKL" * 2,
            "fine-grained": "github_pat_" + "A" * 30,
            "aws key": "AKIA" + "ABCDEFGHIJKLMNOP",
            "jwt": "eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.SflKxwRJSMeKKF2QT4fw",
            "slack": "xox" + "b-1234567890-abcdefghij",
            "npm": "npm_" + "a" * 36,
        }
        for label, secret in planted.items():
            with self.subTest(label):
                out = dr.scrub(f"step output {secret} more output")
                self.assertNotIn(secret, out)
                self.assertIn(dr.REDACTED, out)

    def test_assignments_headers_urls_and_key_blocks_are_removed(self):
        cases = [
            ("password=hunter2hunter2", "hunter2hunter2"),
            ("AWS_SECRET_ACCESS_KEY: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI"),
            ("export API_TOKEN='abcdef123456'", "abcdef123456"),
            ("Authorization: Bearer abcdefghijklmnop1234", "abcdefghijklmnop1234"),
            ("git clone https://x-access-token:" + "s3cr3tvalue" + "@github.com/o/r.git", "s3cr3tvalue"),
            ("-----" + "BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nzzzz\n-----END RSA PRIVATE KEY-----", "MIIEowIBAAKCAQEA"),
        ]
        for text, secret in cases:
            with self.subTest(text[:30]):
                self.assertNotIn(secret, dr.scrub(text))

    def test_ordinary_log_text_survives(self):
        text = f"Run python3 -m pytest\ncommit {SHA}\n12 passed, 1 failed in 3.1s\nERROR tests/test_x.py::test_y"
        self.assertEqual(dr.scrub(text), text)


# ---------------------------------------------------------------------------
class StatusTests(unittest.TestCase):
    def _gh(self, runs_total=3, per_page=2, mergeable_state="clean"):
        gh = FakeGitHub()
        gh.add(f"{API}/repos/{GATE}/pulls/7", _pr(mergeable_state=mergeable_state))
        runs = [_run(i, f"wf-{i}", conclusion=c) for i, c in zip((1, 2, 3), ("success", "failure", None))]
        # two pages of the same query, the way GitHub pages it
        gh.add(f"{API}/repos/{GATE}/actions/runs?head_sha={SHA}&per_page=100&page=1", {"total_count": runs_total, "workflow_runs": runs[:per_page]})
        gh.add(f"{API}/repos/{GATE}/actions/runs?head_sha={SHA}&per_page=100&page=2", {"total_count": runs_total, "workflow_runs": runs[per_page:]})
        return gh

    def test_t6_every_run_on_the_head_commit_is_listed_and_matches_github(self):
        status, body, minted = _call("pr_status", {"repo": GATE, "number": "7"}, self._gh())
        self.assertEqual(status, 200)
        self.assertEqual([r["run_id"] for r in body["runs"]], [1, 2, 3])
        self.assertEqual(body["runs_total"], 3)
        self.assertTrue(body["runs_complete"])
        self.assertEqual([(r["workflow"], r["status"], r["conclusion"]) for r in body["runs"]],
                         [("wf-1", "completed", "success"), ("wf-2", "completed", "failure"), ("wf-3", "completed", None)])
        self.assertEqual(body["head"]["sha"], SHA)
        self.assertEqual(body["base"], "v4/main")
        self.assertEqual(body["state"], "open")
        self.assertEqual(body["linked_task"], "ENC-TSK-T65-0A")
        self.assertEqual(minted, ["enceladus"])

    def test_behind_is_never_false_by_inference(self):
        for state, expect in (("behind", True), ("clean", False), ("blocked", None), ("dirty", None),
                              ("unstable", None), ("unknown", None), (None, None)):
            with self.subTest(state):
                _, body, _ = _call("pr_status", {"repo": GATE, "number": "7"}, self._gh(mergeable_state=state))
                self.assertEqual(body["behind"], expect)
                self.assertEqual(body["mergeable_state"], state)
                if expect is None:
                    self.assertIn("GitHub did not say", body["behind_note"])
                else:
                    self.assertIsNone(body["behind_note"])
                self.assertNotIn("behind_by", body)

    def test_mergeable_null_is_passed_through_not_guessed(self):
        gh = self._gh()
        gh.routes[0] = (gh.routes[0][0], 200, {}, json.dumps(_pr(mergeable=None, mergeable_state="unknown")).encode())
        _, body, _ = _call("pr_status", {"repo": GATE, "number": "7"}, gh)
        self.assertIsNone(body["mergeable"])

    def test_a_merged_pull_request_says_merged(self):
        gh = self._gh()
        pr = _pr(state="closed"); pr["merged"] = True
        gh.routes[0] = (gh.routes[0][0], 200, {}, json.dumps(pr).encode())
        _, body, _ = _call("pr_status", {"repo": GATE, "number": "7"}, gh)
        self.assertEqual(body["state"], "merged")

    def test_missing_or_bad_number_and_unknown_pull_request(self):
        self.assertEqual(_call("pr_status", {"repo": GATE}, FakeGitHub())[0], 400)
        self.assertEqual(_call("pr_status", {"repo": GATE, "number": "0"}, FakeGitHub())[0], 400)
        self.assertEqual(_call("pr_status", {"repo": GATE, "number": "x"}, FakeGitHub())[0], 400)
        self.assertEqual(_call("pr_status", {"repo": GATE, "number": "9"}, FakeGitHub())[0], 404)


# ---------------------------------------------------------------------------
class ListTests(unittest.TestCase):
    def test_open_pull_requests_with_head_base_and_linked_task(self):
        gh = FakeGitHub()
        gh.add(f"{API}/repos/{FIN}/pulls?state=open&per_page=100&page=1", [
            _pr(11, title="FIN-TSK-198: create employer", head_ref="agent/fin-tsk-198-create-employer"),
            _pr(12, title="no task here", head_ref="feature/something"),
            _pr(13, title="no task in the title", head_ref="agent/enc-tsk-t64-0b-registry-repos"),
        ])
        status, body, minted = _call("pr_list", {"repo": FIN}, gh)
        self.assertEqual(status, 200)
        self.assertEqual(body["count"], 3)
        self.assertEqual([r["linked_task"] for r in body["pull_requests"]], ["FIN-TSK-198", None, "ENC-TSK-T64-0B"])
        row = body["pull_requests"][0]
        self.assertEqual((row["base"], row["head"]["ref"], row["number"]), ("v4/main", "agent/fin-tsk-198-create-employer", 11))
        self.assertEqual(minted, ["finance"])

    def test_linked_task_forms(self):
        self.assertEqual(dr.linked_task("ENC-TSK-T65-0A: x", None), "ENC-TSK-T65-0A")
        self.assertEqual(dr.linked_task(None, "agent/ENC-TSK-T62-remove-github-token-route"), "ENC-TSK-T62")
        self.assertEqual(dr.linked_task(None, "agent/enc-tsk-1292-session"), "ENC-TSK-1292")
        self.assertIsNone(dr.linked_task("nothing", "main"))


# ---------------------------------------------------------------------------
def _big_log(failing_text="boom: assertion failed", total_lines=60000):
    head = "\n".join(f"2026-12-23T01:00:{i % 60:02d}.0000000Z noise line {i} " + "x" * 80 for i in range(total_lines))
    tail = "\n".join([
        "2026-12-23T01:10:00.0000000Z ##[group]Run python3 -m pytest",
        "2026-12-23T01:10:01.0000000Z collected 40 items",
        f"2026-12-23T01:10:02.0000000Z token in output {SECRET_TOKEN}",
        "2026-12-23T01:10:03.0000000Z ##[warning]deprecated thing",
        f"2026-12-23T01:10:04.0000000Z FAILED tests/test_x.py::test_y - {failing_text}",
        "2026-12-23T01:10:05.0000000Z ##[error]Process completed with exit code 1.",
        "2026-12-23T01:10:06.0000000Z ##[group]Post Run actions/checkout@v4",
        "2026-12-23T01:10:07.0000000Z cleanup chatter after the failure",
    ])
    return (head + "\n" + tail).encode()


class FailureTests(unittest.TestCase):
    LOG_URL = "https://productionresultssa1.blob.core.windows.net/actions-results/abc?sig=signed"

    def _gh(self, log=None, location=None, repo=GATE):
        gh = FakeGitHub()
        gh.add(f"{API}/repos/{repo}/pulls/7", _pr())
        gh.add(f"{API}/repos/{repo}/actions/runs?head_sha={SHA}&per_page=100&page=1", {"total_count": 2, "workflow_runs": [
            {**_run(100, "CI", conclusion="success"), "updated_at": "2026-12-23T01:00:00Z"},
            {**_run(101, "Deploy", conclusion="failure"), "updated_at": "2026-12-23T01:05:00Z"},
        ]})
        gh.add(f"{API}/repos/{repo}/actions/runs/101/jobs", {"jobs": [
            {"id": 900, "name": "build", "conclusion": "success", "html_url": "u1", "steps": []},
            {"id": 901, "name": "test", "conclusion": "failure", "html_url": "https://github.com/o/r/actions/runs/101/job/901",
             "steps": [{"number": 1, "name": "Set up job", "conclusion": "success"},
                       {"number": 4, "name": "Run tests", "conclusion": "failure"}]},
        ]})
        gh.add(f"{API}/repos/{repo}/actions/runs/101", _run(101, "Deploy", conclusion="failure"))
        gh.add(f"{API}/repos/{repo}/actions/jobs/901/logs", b"", status=302, headers={"location": location or self.LOG_URL})
        gh.add((location or self.LOG_URL), log if log is not None else _big_log())
        return gh

    def test_t7_failing_step_and_at_most_6kb_and_80_lines_never_a_whole_log(self):
        log = _big_log()
        self.assertGreater(len(log), 4 * 1024 * 1024)
        status, body, _ = _call("ci_failure", {"repo": GATE, "number": "7"}, self._gh(log))
        self.assertEqual(status, 200)
        self.assertTrue(body["failing"])
        self.assertEqual(body["failing_job"]["name"], "test")
        self.assertEqual((body["failing_step"]["number"], body["failing_step"]["name"]), (4, "Run tests"))
        text = body["log"]["text"]
        self.assertLessEqual(len(text.encode()), dr.LOG_MAX_BYTES)
        self.assertLessEqual(len(text.splitlines()), dr.LOG_LINES)
        self.assertLessEqual(body["log"]["bytes_total"], dr.LOG_MAX_BYTES)
        self.assertLess(len(json.dumps(body["log"])), len(log) // 100)
        self.assertIn("exit code 1", text)                       # ends at the failure
        self.assertNotIn("cleanup chatter after the failure", text)
        self.assertNotIn("noise line 5 ", text)                  # the start of the log is not in it
        self.assertNotIn("2026-12-23T", text)                    # timestamps stripped to save bytes

    def test_the_log_is_read_to_a_bounded_tail_only(self):
        gh = self._gh()
        status, body, _ = _call("ci_failure", {"repo": GATE, "number": "7"}, gh)
        self.assertEqual(status, 200)
        self.assertLessEqual(dr.TAIL_WINDOW_BYTES, 1024 * 1024)

    def test_token_shaped_strings_in_the_log_never_leave(self):
        _, body, _ = _call("ci_failure", {"repo": GATE, "number": "7"}, self._gh())
        wire = json.dumps(body)
        self.assertNotIn(SECRET_TOKEN, wire)
        self.assertIn(dr.REDACTED, body["log"]["text"])

    def test_annotations_name_their_source_and_count_inside_the_cap(self):
        _, body, _ = _call("ci_failure", {"repo": GATE, "number": "7"}, self._gh())
        self.assertEqual(body["annotations"], ["warning: deprecated thing", "error: Process completed with exit code 1."])
        self.assertIn("not Checks API", body["annotations_source"])
        self.assertEqual(body["log"]["bytes_total"], body["log"]["bytes"] + body["log"]["annotation_bytes"])

    def test_many_long_annotations_still_fit_the_cap_and_are_scrubbed(self):
        lines = [f"##[error]failure {i} password=hunter2hunter2 " + "y" * 250 for i in range(40)]
        out = dr.digest_log("\n".join(lines))
        self.assertLessEqual(out["bytes_total"], dr.LOG_MAX_BYTES)
        self.assertLessEqual(out["annotation_bytes"], dr.ANNOTATION_BUDGET_BYTES)
        self.assertNotIn("hunter2hunter2", json.dumps(out))
        self.assertGreater(out["annotations_dropped"], 0)

    def test_by_run_id(self):
        _, body, _ = _call("ci_failure", {"repo": GATE, "run_id": "101"}, self._gh())
        self.assertEqual(body["run"]["run_id"], 101)
        self.assertEqual(body["failing_job"]["id"], 901)

    def test_give_exactly_one_of_number_and_run_id(self):
        self.assertEqual(_call("ci_failure", {"repo": GATE}, self._gh())[0], 400)
        self.assertEqual(_call("ci_failure", {"repo": GATE, "number": "7", "run_id": "101"}, self._gh())[0], 400)

    def test_a_green_pull_request_has_nothing_failing(self):
        gh = FakeGitHub()
        gh.add(f"{API}/repos/{GATE}/pulls/7", _pr())
        gh.add(f"{API}/repos/{GATE}/actions/runs?head_sha={SHA}", {"total_count": 1, "workflow_runs": [_run(5, "CI")]})
        status, body, _ = _call("ci_failure", {"repo": GATE, "number": "7"}, gh)
        self.assertEqual(status, 200)
        self.assertFalse(body["failing"])

    def test_the_token_goes_to_github_and_not_to_the_log_host(self):
        gh = self._gh()
        _call("ci_failure", {"repo": GATE, "number": "7"}, gh)
        for url, headers in gh.calls:
            if url.startswith(self.LOG_URL):
                self.assertNotIn("Authorization", headers)
            else:
                self.assertTrue(url.startswith(API))
                self.assertEqual(headers["Authorization"], f"Bearer {SECRET_TOKEN}")

    def test_a_lookalike_redirect_host_is_refused_and_nothing_is_fetched_from_it(self):
        for bad in ("https://evilgithub.com/log", "https://github.com.evil.example/log", "http://pipelines.actions.githubusercontent.com/x",
                    "https://blob.core.windows.net.evil.example/x"):
            with self.subTest(bad):
                gh = self._gh(location=bad)
                status, body, _ = _call("ci_failure", {"repo": GATE, "number": "7"}, gh)
                self.assertEqual(status, 200)
                self.assertNotIn("text", json.dumps(body.get("log") or {}))
                self.assertEqual(body["log_error"]["code"], "UPSTREAM_GITHUB")
                self.assertFalse(any(u.startswith(bad) for u, _ in gh.calls))

    def test_allowed_log_hosts(self):
        for ok in ("https://pipelines.actions.githubusercontent.com/x", "https://productionresultssa4.blob.core.windows.net/x",
                   "https://api.github.com/x"):
            with self.subTest(ok):
                _, body, _ = _call("ci_failure", {"repo": GATE, "number": "7"}, self._gh(location=ok))
                self.assertIsNotNone(body.get("log"))


class NewestRunPerWorkflowTests(unittest.TestCase):
    """A failure that a newer run of the same workflow replaced is not a failure."""

    def _gh(self, runs):
        gh = FakeGitHub()
        gh.add(f"{API}/repos/{GATE}/pulls/7", _pr())
        gh.add(f"{API}/repos/{GATE}/actions/runs?head_sha={SHA}&per_page=100&page=1", {"total_count": len(runs), "workflow_runs": runs})
        gh.add(f"{API}/repos/{GATE}/actions/runs/{runs[-1]['id']}/jobs", {"jobs": []})
        return gh

    def _failure(self, runs):
        return _call("ci_failure", {"repo": GATE, "number": "7"}, self._gh(runs))[1]

    def test_fail_then_pass_is_not_failing(self):
        body = self._failure([_run(1, "PR Commit Gate", conclusion="failure", created="2026-12-23T01:00:00Z", number=1),
                              _run(2, "PR Commit Gate", conclusion="success", created="2026-12-23T01:05:00Z", number=2)])
        self.assertFalse(body["failing"])
        self.assertEqual(body["in_progress"], 0)

    def test_fail_then_running_is_in_progress_not_failing(self):
        body = self._failure([_run(1, "PR Commit Gate", conclusion="failure", created="2026-12-23T01:00:00Z", number=1),
                              _run(2, "PR Commit Gate", status="in_progress", conclusion=None, created="2026-12-23T01:05:00Z", number=2)])
        self.assertFalse(body["failing"])
        self.assertEqual(body["in_progress"], 1)
        self.assertIn("still running", body["message"])

    def test_pass_then_fail_is_failing_and_names_the_newer_run(self):
        runs = [_run(1, "CI", conclusion="success", created="2026-12-23T01:00:00Z", number=1),
                _run(2, "CI", conclusion="failure", created="2026-12-23T01:05:00Z", number=2)]
        gh = self._gh(runs)
        gh.add(f"{API}/repos/{GATE}/actions/runs/2/jobs", {"jobs": [{"id": 5, "name": "test", "conclusion": "failure", "html_url": "u", "steps": []}]})
        gh.add(f"{API}/repos/{GATE}/actions/jobs/5/logs", b"", status=404)
        status, body, _ = _call("ci_failure", {"repo": GATE, "number": "7"}, gh)
        self.assertTrue(body["failing"])
        self.assertEqual(body["run"]["run_id"], 2)

    def test_the_same_workflow_on_two_events_is_two_workflows(self):
        runs = [_run(1, "CI", conclusion="failure", event="push", created="2026-12-23T01:00:00Z", number=1),
                _run(2, "CI", conclusion="success", event="pull_request", created="2026-12-23T01:05:00Z", number=2)]
        gh = self._gh(runs)
        gh.add(f"{API}/repos/{GATE}/actions/runs/1/jobs", {"jobs": []})
        self.assertTrue(_call("ci_failure", {"repo": GATE, "number": "7"}, gh)[1]["failing"])

    def test_a_failed_run_that_ran_no_job_says_so(self):
        body = self._failure([_run(1, "CI", conclusion="failure", created="2026-12-23T01:00:00Z", number=1)])
        self.assertTrue(body["failing"])
        self.assertIsNone(body["failing_job"])
        self.assertEqual(body["message"], "the run failed without running a job")

    def test_a_run_with_jobs_but_none_failing_keeps_its_old_words(self):
        runs = [_run(1, "CI", conclusion="failure", created="2026-12-23T01:00:00Z", number=1)]
        gh = FakeGitHub()
        gh.add(f"{API}/repos/{GATE}/pulls/7", _pr())
        gh.add(f"{API}/repos/{GATE}/actions/runs?head_sha={SHA}&per_page=100&page=1", {"total_count": 1, "workflow_runs": runs})
        gh.add(f"{API}/repos/{GATE}/actions/runs/1/jobs", {"jobs": [{"id": 5, "name": "build", "conclusion": "success", "html_url": "u", "steps": []}]})
        body = _call("ci_failure", {"repo": GATE, "number": "7"}, gh)[1]
        self.assertEqual(body["message"], "the run has no failing job")

    def test_status_keeps_every_run_and_marks_the_superseded_ones(self):
        runs = [_run(1, "PR Commit Gate", conclusion="failure", created="2026-12-23T01:00:00Z", number=1),
                _run(2, "PR Commit Gate", conclusion="success", created="2026-12-23T01:05:00Z", number=2),
                _run(3, "CI", conclusion="failure", created="2026-12-23T01:01:00Z", number=1),
                _run(4, "Deploy", status="in_progress", conclusion=None, created="2026-12-23T01:02:00Z", number=1)]
        gh = FakeGitHub()
        gh.add(f"{API}/repos/{GATE}/pulls/7", _pr())
        gh.add(f"{API}/repos/{GATE}/actions/runs?head_sha={SHA}&per_page=100&page=1", {"total_count": 4, "workflow_runs": runs})
        _, body, _ = _call("pr_status", {"repo": GATE, "number": "7"}, gh)
        self.assertEqual([r["run_id"] for r in body["runs"]], [1, 2, 3, 4])                  # T-6: every run
        self.assertEqual({r["run_id"]: r["superseded"] for r in body["runs"]}, {1: True, 2: False, 3: False, 4: False})
        self.assertEqual(body["latest_by_workflow"], {"workflows": 3, "failing": 1, "in_progress": 1, "succeeded": 1})


class ScrubEdgeTests(unittest.TestCase):
    PEM_BEGIN = "-----" + "BEGIN RSA PRIVATE KEY-----"
    PEM_END = "-----" + "END RSA PRIVATE KEY-----"
    BODY = [f"MIIEowIBAAKCAQEA{i:03d}" + "Zq" * 20 for i in range(100)]

    def test_a_key_whose_begin_line_is_outside_the_chosen_lines_does_not_leak(self):
        text = "\n".join([self.PEM_BEGIN] + self.BODY + [self.PEM_END, "##[error]Process completed with exit code 1."])
        out = dr.digest_log(text)
        self.assertNotIn("MIIEowIBAAKCAQEA", out["text"])
        self.assertNotIn("ZqZqZq", out["text"])

    def test_an_end_line_with_no_begin_redacts_from_the_start_of_the_text(self):
        # the 512 KB window can start inside the block: its BEGIN line is gone
        text = "\n".join(self.BODY[50:] + [self.PEM_END, "step output after the key", "##[error]boom"])
        out = dr.digest_log(text)
        self.assertNotIn("MIIEowIBAAKCAQEA", out["text"])
        self.assertIn("step output after the key", out["text"])
        self.assertIn(dr.REDACTED, out["text"])

    def test_a_key_in_the_middle_of_the_log_is_redacted_whole(self):
        text = "\n".join(["before", self.PEM_BEGIN] + self.BODY[:5] + [self.PEM_END, "after", "##[error]x"])
        out = dr.digest_log(text)["text"]
        self.assertNotIn("MIIEowIBAAKCAQEA", out)
        self.assertIn("before", out)
        self.assertIn("after", out)

    def test_a_secret_split_across_chosen_and_dropped_lines_is_scrubbed_before_choosing(self):
        lines = [f"noise {i}" for i in range(500)] + ["export DB_PASSWORD=hunter2hunter2", "##[error]x"]
        self.assertNotIn("hunter2hunter2", dr.digest_log("\n".join(lines))["text"])

    def test_a_500kb_line_finishes_well_under_a_second_and_is_cut(self):
        for label, line in (("dots and dashes", "a.b-c." * 85000), ("keywords", "token." * 80000), ("base64", "QUJD" * 130000)):
            with self.subTest(label):
                t = time.time()
                out = dr.digest_log("start\n" + line + "\n##[error]boom")
                self.assertLess(time.time() - t, 1.0)
                self.assertLessEqual(out["bytes_total"], dr.LOG_MAX_BYTES)
                self.assertTrue(all(len(ln) <= dr.LINE_MAX_CHARS + len(dr.LINE_CUT_MARK) for ln in out["text"].splitlines()))

    def test_many_pathological_lines_stay_bounded(self):
        text = "\n".join(("password.secret-" * 256) for _ in range(128))   # 512 KB, every line 4 KB
        t = time.time()
        dr.digest_log(text)
        self.assertLess(time.time() - t, 6.0)

    def test_a_long_line_is_cut_and_marked(self):
        out = dr.digest_log("x" * 5000 + "\n##[error]boom")
        first = out["text"].splitlines()[0]
        self.assertEqual(len(first), dr.LINE_MAX_CHARS + len(dr.LINE_CUT_MARK))
        self.assertTrue(first.endswith(dr.LINE_CUT_MARK))

    def test_name_value_pairs_are_still_scrubbed_after_the_pattern_was_bounded(self):
        out = dr.scrub("export MY_API_TOKEN='abcdef123456'\ndb.password=hunter2hunter2\nCLIENT_SECRET: abc123def456")
        for secret in ("abcdef123456", "hunter2hunter2", "abc123def456"):
            self.assertNotIn(secret, out)
        self.assertEqual(out.count("\n"), 2, "a name=value match never eats the next line")


# ---------------------------------------------------------------------------
class ExcludedRepoTests(unittest.TestCase):
    """D-28: a read-excluded repo that keeps the desk gets names, states and links, never text."""

    def _gh(self):
        gh = FakeGitHub()
        gh.add(f"{API}/repos/{NANA}/pulls/7", _pr(title="a title about other people"))
        gh.add(f"{API}/repos/{NANA}/pulls?state=open", [_pr(7, title="a title about other people", head_ref="agent/enc-tsk-t1-0a-x")])
        gh.add(f"{API}/repos/{NANA}/actions/runs?head_sha={SHA}&per_page=100&page=1", {"total_count": 1, "workflow_runs": [
            {**_run(101, "Deploy", conclusion="failure"), "updated_at": "2026-12-23T01:05:00Z"}]})
        gh.add(f"{API}/repos/{NANA}/actions/runs/101/jobs", {"jobs": [
            {"id": 901, "name": "test", "conclusion": "failure", "html_url": "u",
             "steps": [{"number": 4, "name": "Run tests", "conclusion": "failure"}]}]})
        gh.add(f"{API}/repos/{NANA}/actions/jobs/901/logs", b"", status=302, headers={"location": "https://x.blob.core.windows.net/l"})
        gh.add("https://x.blob.core.windows.net/l", b"##[error]secret text about a person\n")
        return gh

    def test_digest_returns_job_and_step_names_and_no_log_text(self):
        gh = self._gh()
        status, body, minted = _call("ci_failure", {"repo": NANA, "number": "7"}, gh)
        self.assertEqual(status, 200)
        self.assertTrue(body["content_withheld"])
        self.assertEqual((body["failing_job"]["name"], body["failing_step"]["name"]), ("test", "Run tests"))
        self.assertIsNone(body["log"])
        self.assertEqual(body["annotations"], [])
        self.assertNotIn("secret text about a person", json.dumps(body))
        self.assertFalse(any("/logs" in u or "blob.core" in u for u, _ in gh.calls), "no log was even fetched")
        self.assertEqual(minted, ["nana"])

    def test_status_and_list_omit_titles(self):
        _, status_body, _ = _call("pr_status", {"repo": NANA, "number": "7"}, self._gh())
        self.assertNotIn("title", status_body)
        self.assertTrue(status_body["content_withheld"])
        self.assertEqual(status_body["base"], "v4/main")                       # names and states stay
        self.assertEqual(status_body["head"]["ref"], "agent/enc-tsk-t65-0a-desk-reads")
        _, list_body, _ = _call("pr_list", {"repo": NANA}, self._gh())
        self.assertNotIn("a title about other people", json.dumps(list_body))
        self.assertEqual(list_body["pull_requests"][0]["linked_task"], "ENC-TSK-T1-0A")   # from the branch name

    def test_excluded_without_write_is_403_unclassified_is_404_and_neither_mints(self):
        for repo, expect in ((RO, 403), (NONE, 404)):
            with self.subTest(repo):
                gh = FakeGitHub()
                status, body, minted = _call("pr_list", {"repo": repo}, gh)
                self.assertEqual(status, expect)
                self.assertEqual(body["error"]["code"], "REPO_EXCLUDED" if expect == 403 else "REPO_NOT_REGISTERED")
                self.assertEqual((minted, gh.calls), ([], []), "no token and no GitHub call")


# ---------------------------------------------------------------------------
class DeployStatusTests(unittest.TestCase):
    def test_recent_deploy_runs_for_a_ref(self):
        gh = FakeGitHub()
        runs = [
            {**_run(1, "Deploy Lambda Artifacts (Gen2)", conclusion="success"), "created_at": "2026-12-23T01:00:00Z", "head_sha": SHA},
            {**_run(2, "CI", conclusion="success"), "created_at": "2026-12-23T02:00:00Z", "head_sha": SHA},
            {**_run(3, "UI Gamma Deploy", conclusion="failure"), "created_at": "2026-12-23T03:00:00Z", "head_sha": SHA},
        ]
        gh.add(f"{API}/repos/{GATE}/actions/runs?branch=v4%2Fmain", {"total_count": 3, "workflow_runs": runs})
        status, body, minted = _call("deploy_status", {"repo": GATE, "ref": "v4/main"}, gh)
        self.assertEqual(status, 200)
        self.assertEqual([r["run_id"] for r in body["runs"]], [3, 1])        # newest first, CI left out
        self.assertEqual(body["runs"][0]["conclusion"], "failure")
        self.assertTrue(body["runs"][0]["url"].startswith("https://github.com/"))
        self.assertEqual(minted, ["enceladus"])

    def test_bad_refs_are_refused(self):
        for ref in ("", "../x", "-x", "a b", "x" * 300):
            self.assertEqual(_call("deploy_status", {"repo": GATE, "ref": ref}, FakeGitHub())[0], 400, ref)


# ---------------------------------------------------------------------------
class SharedRulesTests(unittest.TestCase):
    def test_internal_key_callers_only(self):
        for claims in ({}, {"auth_mode": "cognito"}, None):
            status, body, minted = _call("pr_list", {"repo": GATE}, FakeGitHub(), claims=claims)
            self.assertEqual((status, body["error"]["code"], minted), (403, "PERMISSION_DENIED", []))

    def test_registry_outage_still_serves_the_gate_repo_and_refuses_the_rest(self):
        gh = FakeGitHub()
        gh.add(f"{API}/repos/{GATE}/pulls?state=open", [])
        self.assertEqual(_call("pr_list", {"repo": GATE}, gh, registry={})[0], 200)
        self.assertEqual(_call("pr_list", {"repo": FIN}, FakeGitHub(), registry={})[0], 404)

    def test_bad_repo_argument(self):
        for repo in (None, "", "finance", "a/b/c", "../x"):
            self.assertEqual(_call("pr_list", {"repo": repo}, FakeGitHub())[0], 400, repo)

    def test_github_403_is_reported_as_upstream_not_as_our_authorization_defect(self):
        gh = FakeGitHub()
        gh.add(f"{API}/repos/{GATE}/pulls?state=open", b'{"message":"forbidden"}', status=403)
        status, body, _ = _call("pr_list", {"repo": GATE}, gh)
        self.assertEqual((status, body["error"]["code"], body["error"]["upstream_status"]), (502, "UPSTREAM_GITHUB", 403))

    def test_unexpected_errors_leak_nothing(self):
        class Boom(FakeGitHub):
            def request(self, *a, **k):
                raise RuntimeError(f"secret {SECRET_TOKEN}")
        status, body, _ = _call("pr_list", {"repo": GATE}, Boom())
        self.assertEqual(status, 500)
        self.assertNotIn(SECRET_TOKEN, json.dumps(body))


# ---------------------------------------------------------------------------
_spec = importlib.util.spec_from_file_location("github_integration_t65_0a", os.path.join(HERE, "lambda_function.py"))
gi = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gi)


class MintScopeAndRoutingTests(unittest.TestCase):
    """AC 4: each mint on these routes names one repo and read permissions only."""

    def _invoke(self, path, query):
        gh = FakeGitHub()
        gh.add(f"{API}/repos/{FIN}/", {"total_count": 0, "workflow_runs": []})
        gh.add(f"{API}/repos/{FIN}/pulls?state=open", [])
        event = {"requestContext": {"http": {"method": "GET", "path": path}}, "rawPath": path,
                 "headers": {"x-coordination-internal-key": "k"}, "queryStringParameters": query}
        with patch.object(gi, "_authenticate", return_value=({"auth_mode": "internal-key"}, None)), \
             patch.object(gi, "_load_registry", return_value=_registry()), \
             patch.object(gi.code_snapshot, "UrllibTransport", return_value=gh), \
             patch.object(gi, "get_installation_token", return_value=SECRET_TOKEN) as mint:
            res = gi.lambda_handler(event, None)
        return res, mint

    def test_each_route_mints_one_repo_with_pull_requests_and_actions_read_only(self):
        for path, query in (
            ("/api/v1/github/pr/list", {"repo": FIN}),
            ("/api/v1/github/pr/status", {"repo": FIN, "number": "7"}),
            ("/api/v1/github/ci/failure", {"repo": FIN, "run_id": "101"}),
            ("/api/v1/github/deploy/status", {"repo": FIN, "ref": "v4/main"}),
        ):
            with self.subTest(path):
                _, mint = self._invoke(path, query)
                mint.assert_called_once()
                self.assertEqual(mint.call_args[1]["scope"],
                                 {"repositories": ["finance"], "permissions": {"pull_requests": "read", "actions": "read"}})

    def test_the_scope_has_only_read_levels(self):
        self.assertEqual(set(dr.DESK_READ_PERMISSIONS.values()), {"read"})
        self.assertEqual(set(dr.DESK_READ_PERMISSIONS), {"pull_requests", "actions"})

    def test_four_routes_are_routed_and_the_old_ones_still_are(self):
        for path in ("/api/v1/github/pr/list", "/api/v1/github/pr/status", "/api/v1/github/ci/failure", "/api/v1/github/deploy/status"):
            res, _ = self._invoke(path, {"repo": FIN, "number": "7", "ref": "main", "run_id": "1"})
            self.assertNotEqual(res["statusCode"], 404, path)
        with patch.object(gi, "_authenticate", return_value=({"auth_mode": "internal-key"}, None)):
            res = gi.lambda_handler({"requestContext": {"http": {"method": "GET", "path": "/api/v1/github/nope"}},
                                     "rawPath": "/api/v1/github/nope", "headers": {}}, None)
        self.assertEqual(res["statusCode"], 404)

    def test_post_to_a_desk_route_is_not_routed(self):
        with patch.object(gi, "_authenticate", return_value=({"auth_mode": "internal-key"}, None)):
            res = gi.lambda_handler({"requestContext": {"http": {"method": "POST", "path": "/api/v1/github/pr/list"}},
                                     "rawPath": "/api/v1/github/pr/list", "headers": {}}, None)
        self.assertEqual(res["statusCode"], 404)

    def test_the_templates_hold_exactly_the_four_new_routes(self):
        root = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
        wanted = ["GET /api/v1/github/pr/status", "GET /api/v1/github/pr/list",
                  "GET /api/v1/github/ci/failure", "GET /api/v1/github/deploy/status"]
        for name in ("03-api.yaml", "03-api-import-escalation-authorizer-p01.yaml"):
            with open(os.path.join(root, "infrastructure", "cloudformation", name), encoding="utf-8") as fh:
                text = fh.read()
            for route in wanted:
                self.assertEqual(text.count(f"RouteKey: {route}\n"), 1, f"{name}: {route}")


if __name__ == "__main__":
    unittest.main()
