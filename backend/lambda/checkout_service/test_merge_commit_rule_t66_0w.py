"""ENC-TSK-T66-0W: merged-main is accepted only on a pull request that carries the task's own commit.

Found on gamma: ZNC-TSK-0IM (at pr, its own pull request open) was advanced to merged-main with another task's merged
pull request, because _validate_pr_merged compared merged_at only. The rule: the task's recorded commit_sha is the pull
request's head, or one of its commits (squash and rebase merges), or an ancestor of its merge commit (combined pull
requests, promotes, pull requests of more than 250 commits).

No AWS, no GitHub, no network: the GitHub read is a small fake of the REST routes the rule uses.

Run: python3 -m pytest test_merge_commit_rule_t66_0w.py -q
"""

from __future__ import annotations

import pytest
import importlib.util
import json
import os
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "shared_layer", "python"))

import merge_commit_rule as rule  # noqa: E402

_SPEC = importlib.util.spec_from_file_location(
    "checkout_service_t66_0w", os.path.join(os.path.dirname(__file__), "lambda_function.py")
)
checkout_service = importlib.util.module_from_spec(_SPEC)
assert _SPEC and _SPEC.loader
sys.modules[_SPEC.name] = checkout_service
_SPEC.loader.exec_module(checkout_service)
# ENC-TSK-U27: the scope check runs in these tests too. It reads an empty registry here, never AWS.
checkout_service._scope_ddb = Mock(**{"get_item.return_value": {}, "scan.return_value": {}})
checkout_service._resolve_github_repo = lambda project_id: ("NX-2021-L", "enceladus")


def sha(n: int) -> str:
    return f"{n:040x}"


TASK_COMMIT = sha(0xA1)
HEAD = sha(0xB2)
MERGE = sha(0xC3)
PARENT0 = sha(0xD0)


class FakeGitHub:
    """The routes the rule reads. commits: list of shas of the pull request; ancestors: shas that are ancestors of MERGE."""

    def __init__(self, *, head=HEAD, merge=MERGE, commits=(), ancestors=(), total=None, pr_status=200,
                 commits_status=200, compare_status=200, compare_override=None, pr_body=None, base_ancestors=(),
                 parents=None, merge_status=200):
        self.base_ancestors, self.merge_status = set(base_ancestors), merge_status
        self.parents = [{"sha": PARENT0}, {"sha": HEAD}] if parents is None else parents
        self.head, self.merge, self.commits, self.ancestors = head, merge, list(commits), set(ancestors)
        self.total = len(self.commits) if total is None else total
        self.pr_status, self.commits_status, self.compare_status = pr_status, commits_status, compare_status
        self.compare_override, self.pr_body = compare_override, pr_body
        self.paths = []

    def __call__(self, path):
        self.paths.append(path)
        if "/pulls/" in path and "/commits" not in path:
            if self.pr_status != 200:
                return self.pr_status, {"message": "x"}
            body = {"head": {"sha": self.head}, "merge_commit_sha": self.merge, "commits": self.total, "merged_at": "2026-12-23T00:00:00Z"}
            body.update(self.pr_body or {})
            return 200, body
        if "/commits?" in path:
            if self.commits_status != 200:
                return self.commits_status, {"message": "x"}
            page = int(path.split("&page=")[1])
            per = int(path.split("per_page=")[1].split("&")[0])
            chunk = self.commits[(page - 1) * per: page * per]
            return 200, [{"sha": c} for c in chunk]
        if "/compare/" in path:
            if self.compare_status != 200:
                return self.compare_status, {"message": "x"}
            base, rest = path.split("/compare/")[1].split("...")
            target = rest.split("?")[0]
            if self.compare_override and target == self.merge:
                return 200, {"status": self.compare_override}
            pool = self.base_ancestors if target == PARENT0 else self.ancestors
            return 200, {"status": "ahead" if base in pool else "diverged"}
        if path.rsplit("/", 1)[-1] == self.merge and "/commits/" in path:
            if self.merge_status != 200:
                return self.merge_status, {"message": "x"}
            return 200, {"sha": self.merge, "parents": self.parents}
        raise AssertionError(path)


def decide(gh, commit=TASK_COMMIT, owner="o", repo="r", pr=7):
    return rule.commit_in_merge(gh, owner, repo, pr, commit)


class RuleTests(unittest.TestCase):
    def test_the_commit_is_the_pull_requests_head(self):
        out = decide(FakeGitHub(head=TASK_COMMIT))
        self.assertEqual((out["in_merge"], out["how"]), (True, "pr_head"))

    def test_squash_or_rebase_merge_the_commit_is_one_of_the_pull_requests_commits(self):
        gh = FakeGitHub(commits=[sha(1), TASK_COMMIT, HEAD], ancestors=())  # the merge commit does not contain it
        out = decide(gh)
        self.assertEqual((out["in_merge"], out["how"]), (True, "pr_commit"))
        self.assertFalse([p for p in gh.paths if "/compare/" in p])  # no compare needed

    def test_combined_pull_request_the_commit_is_an_ancestor_of_the_merge_commit(self):
        gh = FakeGitHub(commits=[sha(1), sha(2)], ancestors={TASK_COMMIT})
        out = decide(gh)
        self.assertEqual((out["in_merge"], out["how"]), (True, "ancestor_of_merge_commit"))

    def test_identical_to_the_merge_commit_counts(self):
        out = decide(FakeGitHub(commits=[sha(1)], compare_override="identical"))
        self.assertEqual(out["how"], "ancestor_of_merge_commit")

    def test_a_foreign_pull_request_is_refused(self):
        out = decide(FakeGitHub(commits=[sha(1), sha(2)], ancestors={sha(9)}))
        self.assertFalse(out["in_merge"])
        self.assertEqual((out["pr_head"], out["merge_commit"]), (HEAD, MERGE))

    def test_a_commit_already_in_the_base_before_the_merge_is_not_vouched_for_by_a_later_pull_request(self):
        gh = FakeGitHub(commits=[sha(1)], ancestors={TASK_COMMIT}, base_ancestors={TASK_COMMIT})
        out = decide(gh)
        self.assertFalse(out["in_merge"])
        self.assertTrue(out["already_on_base"])

    def test_a_squash_merge_commit_only_vouches_for_itself(self):
        # single parent: everything in its history was in the base already
        gh = FakeGitHub(commits=[sha(1)], parents=[{"sha": PARENT0}], ancestors={TASK_COMMIT}, base_ancestors={TASK_COMMIT})
        self.assertFalse(decide(gh)["in_merge"])

    def test_the_merge_commit_itself_counts(self):
        gh = FakeGitHub(commits=[sha(1)], compare_override="identical")
        self.assertEqual(decide(gh, commit=MERGE)["how"], "ancestor_of_merge_commit")

    def test_the_merge_commit_cannot_be_read_is_an_error(self):
        with self.assertRaises(rule.MergeReadError):
            decide(FakeGitHub(commits=[sha(1)], ancestors={TASK_COMMIT}, merge_status=500))

    def test_a_commit_that_is_behind_or_diverged_is_not_an_ancestor(self):
        for status in ("behind", "diverged"):
            out = decide(FakeGitHub(commits=[sha(1)], compare_override=status))
            self.assertFalse(out["in_merge"], status)

    def test_a_commit_github_does_not_know_is_not_in_the_merge(self):
        for status in (404, 422):
            self.assertFalse(decide(FakeGitHub(commits=[sha(1)], compare_status=status))["in_merge"], status)

    def test_head_that_later_got_the_base_merged_in_is_settled_by_the_commit_list(self):
        merged_in = [sha(100 + i) for i in range(40)]  # commits of main brought in by a merge
        gh = FakeGitHub(head=sha(0xEE), commits=[TASK_COMMIT] + merged_in + [sha(0xEE)])
        self.assertEqual(decide(gh)["how"], "pr_commit")

    def test_more_than_250_commits_the_list_is_cut_and_the_ancestor_check_decides(self):
        commits = [sha(1000 + i) for i in range(250)]
        gh = FakeGitHub(commits=commits, total=420, ancestors={TASK_COMMIT})
        out = decide(gh)
        self.assertEqual((out["in_merge"], out["how"], out["pr_commits"]), (True, "ancestor_of_merge_commit", 420))
        pages = [p for p in gh.paths if "/commits?" in p]
        self.assertEqual(len(pages), 3)  # GitHub lists 250 at most: never a fourth page
        # and the foreign case on the same big pull request is still refused
        self.assertFalse(decide(FakeGitHub(commits=commits, total=420, ancestors=()))["in_merge"])

    def test_a_commit_on_the_last_listed_page_is_found(self):
        commits = [sha(1000 + i) for i in range(230)] + [TASK_COMMIT]
        self.assertEqual(decide(FakeGitHub(commits=commits, total=231))["how"], "pr_commit")

    def test_no_merge_commit_reported_means_only_the_lists_count(self):
        out = decide(FakeGitHub(merge="", commits=[sha(1)]))
        self.assertFalse(out["in_merge"])

    def test_case_and_space_do_not_matter(self):
        self.assertTrue(decide(FakeGitHub(head=TASK_COMMIT), commit=f"  {TASK_COMMIT.upper()} ")["in_merge"])

    def test_the_repository_in_the_paths_is_the_one_given(self):
        gh = FakeGitHub(commits=[TASK_COMMIT])
        decide(gh, owner="other-org", repo="other-repo", pr=12)
        self.assertTrue(all(p.startswith("/repos/other-org/other-repo/") for p in gh.paths), gh.paths)
        self.assertIn("/repos/other-org/other-repo/pulls/12", gh.paths)

    def test_github_that_cannot_be_read_is_an_error_not_a_no(self):
        for kwargs in ({"pr_status": 500}, {"pr_status": 403}, {"pr_status": 429}, {"commits_status": 502},
                       {"compare_status": 500}, {"compare_status": 403}):
            with self.subTest(kwargs=kwargs), self.assertRaises(rule.MergeReadError):
                decide(FakeGitHub(commits=[sha(1)], **kwargs))

    def test_normalize_sha(self):
        self.assertEqual(rule.normalize_sha(" " + TASK_COMMIT.upper()), TASK_COMMIT)
        for bad in (None, "", "abc", "z" * 40, "a" * 39, "a" * 41):
            self.assertEqual(rule.normalize_sha(bad), "")


HOLDER = "test-session"


def _task(**extra):
    task = {
        "status": "pr", "transition_type": "github_pr_deploy", "active_agent_session": True,
        "active_agent_session_id": HOLDER, "components": ["comp-x"], "commit_sha": TASK_COMMIT,
    }
    task.update(extra)
    return task


_COMPONENT_PATCHES = (
    patch.object(checkout_service, "_get_components_lifecycle", return_value={"comp-x": {"lifecycle_status": "active"}}),
    patch.object(checkout_service, "_get_component_required_transition_types", return_value=set()),
    patch.object(checkout_service, "_get_required_transition_type", return_value=None),
    patch.object(checkout_service, "_validate_subtask_gate", return_value=None),
)


@pytest.mark.usefixtures("offline_aws")  # ENC-TSK-U46: the required checks read the registry; no live AWS
class MergedMainGateTests(unittest.TestCase):
    EVIDENCE = {"owner": "o", "repo": "r", "pr_id": 7, "merged_at": "2026-12-23T00:00:00Z"}

    def setUp(self):
        for p in _COMPONENT_PATCHES:
            p.start()
            self.addCleanup(p.stop)

    def advance(self, task, gh, evidence=None):
        body = {"target_status": "merged-main", "provider": HOLDER,
                "transition_evidence": dict(evidence or self.EVIDENCE)}
        with patch.object(checkout_service, "_get_task", side_effect=[(200, task), (200, {**task, "status": "merged-main"})]), \
             patch.object(checkout_service, "_set_task_field", return_value=(200, {"success": True})) as set_field, \
             patch.object(checkout_service, "_log_task", return_value=(200, {"success": True})) as log_task, \
             patch.object(checkout_service, "_validate_pr_merged", return_value=(True, "")), \
             patch.object(checkout_service, "_github_request", side_effect=lambda path, repo=None, sha=None: gh(path)):
            resp = checkout_service._handle_advance("enceladus", "ENC-TSK-NF", body)
        self.written = set_field.called or log_task.called
        return resp

    def body(self, resp):
        return json.loads(resp["body"])

    def test_the_tasks_own_pull_request_is_accepted(self):
        resp = self.advance(_task(), FakeGitHub(commits=[TASK_COMMIT]))
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertTrue(self.written)

    def test_another_tasks_pull_request_is_refused_with_the_typed_code_and_nothing_is_written(self):
        resp = self.advance(_task(), FakeGitHub(commits=[sha(1), sha(2)], ancestors={sha(5)}))
        self.assertEqual(resp["statusCode"], 409)
        out = self.body(resp)
        env = out["error_envelope"]
        self.assertEqual(env["code"], "MERGE_NOT_THIS_TASKS")
        self.assertEqual(env["details"]["commit_sha"], TASK_COMMIT)
        self.assertEqual(env["details"]["pr_id"], 7)
        self.assertIn(TASK_COMMIT, out["error"])
        self.assertIn("#7", out["error"])
        advice = " ".join(env["recommended_next_actions"])
        self.assertIn("pull request that carries your commit", advice)
        self.assertIn("revert_reason", advice)
        self.assertFalse(self.written)

    def test_a_commit_already_on_the_base_gets_its_own_sentence_and_the_flag(self):
        gh = FakeGitHub(commits=[sha(1)], ancestors={TASK_COMMIT}, base_ancestors={TASK_COMMIT})
        resp = self.advance(_task(), gh)
        self.assertEqual(resp["statusCode"], 409)
        out = self.body(resp)
        env = out["error_envelope"]
        self.assertEqual(env["code"], "MERGE_NOT_THIS_TASKS")
        self.assertIs(env["details"]["already_on_base"], True)
        self.assertIn("already on the base", out["error"])
        self.assertIn("earlier merge carries it", out["error"])
        self.assertNotIn("not an ancestor", out["error"])
        self.assertFalse(self.written)
        # the plain refusal keeps its sentence and the flag is false
        out = self.body(self.advance(_task(), FakeGitHub(commits=[sha(1)], ancestors=())))
        self.assertIs(out["error_envelope"]["details"]["already_on_base"], False)
        self.assertIn("not an ancestor of its merge commit", out["error"])

    def test_a_task_with_no_commit_recorded_is_refused_with_its_own_code_and_the_way_out(self):
        task = _task()
        task.pop("commit_sha")
        resp = self.advance(task, FakeGitHub(commits=[TASK_COMMIT]))
        self.assertEqual(resp["statusCode"], 409)
        env = self.body(resp)["error_envelope"]
        self.assertEqual(env["code"], "MERGE_NO_COMMIT_RECORDED")
        self.assertIn("committed", " ".join(env["recommended_next_actions"]))
        self.assertFalse(self.written)

    def test_github_that_cannot_be_read_is_retryable_and_nothing_is_written(self):
        for kwargs in ({"pr_status": 502}, {"commits_status": 500}):
            with self.subTest(kwargs=kwargs):
                resp = self.advance(_task(), FakeGitHub(commits=[TASK_COMMIT], **kwargs))
                self.assertEqual(resp["statusCode"], 503)
                env = self.body(resp)["error_envelope"]
                self.assertEqual(env["code"], "GITHUB_UNAVAILABLE")
                self.assertTrue(env["retryable"])
                self.assertEqual(env["failure_classification"], "external-dependency")
                self.assertFalse(self.written)

    def test_a_task_in_another_repository_is_read_through_the_evidence_owner_and_repo(self):
        gh = FakeGitHub(commits=[TASK_COMMIT])
        resp = self.advance(_task(), gh, {"owner": "other-org", "repo": "other-repo", "pr_id": 7, "merged_at": "2026-12-23T00:00:00Z"})
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertTrue(gh.paths and all(p.startswith("/repos/other-org/other-repo/") for p in gh.paths), gh.paths)

    def test_squash_combined_and_long_pull_requests_are_accepted(self):
        cases = {
            "squash": FakeGitHub(commits=[sha(1), TASK_COMMIT]),
            "combined": FakeGitHub(commits=[sha(1)], ancestors={TASK_COMMIT}),
            "long": FakeGitHub(commits=[sha(2000 + i) for i in range(250)], total=300, ancestors={TASK_COMMIT}),
            "head": FakeGitHub(head=TASK_COMMIT),
        }
        for name, gh in cases.items():
            with self.subTest(name):
                self.assertEqual(self.advance(_task(), gh)["statusCode"], 200)

    def test_the_commit_of_a_re_commit_is_the_one_that_counts(self):
        # after pr -> committed with a new commit_sha the task carries the new one; the old commit alone is refused
        new = sha(0xD4)
        self.assertEqual(self.advance(_task(commit_sha=new), FakeGitHub(commits=[new]))["statusCode"], 200)
        self.assertEqual(self.advance(_task(commit_sha=new), FakeGitHub(commits=[TASK_COMMIT]))["statusCode"], 409)

    def test_the_refusal_does_not_leak_a_credential(self):
        resp = self.advance(_task(), FakeGitHub(commits=[sha(1)]))
        self.assertNotIn("Bearer", resp["body"])
        self.assertNotIn("token", resp["body"].lower().replace("tokens_cleared", ""))


if __name__ == "__main__":
    unittest.main()
