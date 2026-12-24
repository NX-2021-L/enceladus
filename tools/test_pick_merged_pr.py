#!/usr/bin/env python3
"""ENC-ISS-964: tests for tools/pick_merged_pr.py. Run: python3 tools/test_pick_merged_pr.py"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import pick_merged_pr as pmp  # noqa: E402

SHA = "a" * 40
OTHER = "b" * 40


def pr(number, merged_at=None, merge_sha=None, state=None):
    return {
        "number": number,
        "merged_at": merged_at,
        "merge_commit_sha": merge_sha,
        "state": state or ("closed" if merged_at else "open"),
    }


class PickTests(unittest.TestCase):
    def test_commit_contained_by_several_pull_requests_picks_the_merged_one_with_that_merge_commit(self):
        # The real shape of ENC-ISS-964: open pull requests of other lanes come first and merely
        # contain the commit; their merge_commit_sha is a test merge, not the deployed commit.
        pulls = [
            pr(2159, merge_sha=OTHER),
            pr(2173, merge_sha="c" * 40),
            pr(2114, merge_sha=None),
            pr(2165, "2026-12-24T09:19:33Z", SHA),
        ]
        self.assertEqual((2165, "2026-12-24T09:19:33Z"), pmp.pick(pulls, SHA))

    def test_an_open_pull_request_is_never_chosen_even_if_it_is_the_only_one(self):
        self.assertEqual((None, ""), pmp.pick([pr(2159, merge_sha=SHA)], SHA))

    def test_a_merged_pull_request_with_another_merge_commit_is_not_chosen(self):
        pulls = [pr(1000, "2026-12-01T00:00:00Z", OTHER)]
        self.assertEqual((None, ""), pmp.pick(pulls, SHA))

    def test_the_sha_comparison_ignores_case_and_whitespace(self):
        self.assertEqual((7, "t"), pmp.pick([pr(7, "t", SHA.upper())], f" {SHA} "))

    def test_two_merged_pull_requests_with_the_same_merge_commit_pick_the_earliest_merge_then_lowest_number(self):
        pulls = [pr(30, "2026-12-02T00:00:00Z", SHA), pr(20, "2026-12-01T00:00:00Z", SHA), pr(10, "2026-12-01T00:00:00Z", SHA)]
        self.assertEqual((10, "2026-12-01T00:00:00Z"), pmp.pick(pulls, SHA))

    def test_message_fallback_merge_pull_request_line(self):
        msg = "Merge pull request #2165 from NX-2021-L/surgical/x\n\nbody mentions #1 and (#2)"
        self.assertEqual((2165, ""), pmp.pick([pr(2159, merge_sha=SHA)], SHA, msg))

    def test_message_fallback_squash_suffix_on_the_first_line_only(self):
        self.assertEqual((321, ""), pmp.pick([], SHA, "fix the thing (#321)\n\nfixes (#99)"))
        self.assertEqual((None, ""), pmp.pick([], SHA, "fix the thing\n\nsee (#99)"))

    def test_message_fallback_does_not_take_a_bare_hash_number(self):
        self.assertEqual((None, ""), pmp.pick([], SHA, "Revert part of #123 because #456"))

    def test_the_merged_pull_request_wins_over_the_message(self):
        pulls = [pr(5, "2026-12-01T00:00:00Z", SHA)]
        self.assertEqual((5, "2026-12-01T00:00:00Z"), pmp.pick(pulls, SHA, "Merge pull request #9 from x/y"))

    def test_nothing_at_all(self):
        self.assertEqual((None, ""), pmp.pick([], SHA, ""))
        self.assertEqual((None, ""), pmp.pick([{"number": "x"}, {}], SHA))
        self.assertEqual((None, ""), pmp.pick([pr(1, "t", SHA)], ""))


class ParseTests(unittest.TestCase):
    def test_json_lines_and_array_and_garbage(self):
        a, b = pr(1, "t", SHA), pr(2)
        self.assertEqual([a, b], pmp.parse_pulls(json.dumps(a) + "\n" + json.dumps(b) + "\n"))
        self.assertEqual([a, b], pmp.parse_pulls(json.dumps([a, b])))
        self.assertEqual([a], pmp.parse_pulls("not json\n" + json.dumps(a)))
        self.assertEqual([], pmp.parse_pulls(""))
        self.assertEqual([], pmp.parse_pulls("   \n"))


class CommandLineTests(unittest.TestCase):
    def run_cli(self, pulls, message=""):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as fh:
            fh.write("\n".join(json.dumps(p) for p in pulls))
            path = fh.name
        try:
            out = subprocess.run(
                [sys.executable, os.path.join(os.path.dirname(__file__), "pick_merged_pr.py"),
                 "--commit", SHA, "--pulls", path, "--message", message],
                capture_output=True, text=True, check=True,
            )
        finally:
            os.unlink(path)
        return out.stdout

    def test_prints_number_tab_merged_at(self):
        out = self.run_cli([pr(2159, merge_sha=SHA), pr(2165, "2026-12-24T09:19:33Z", SHA)])
        self.assertEqual("2165\t2026-12-24T09:19:33Z\n", out)

    def test_prints_a_lone_tab_when_nothing_qualifies(self):
        self.assertEqual("\t\n", self.run_cli([pr(2159, merge_sha=SHA)]))

    def test_message_fallback_prints_number_and_empty_merged_at(self):
        self.assertEqual("2165\t\n", self.run_cli([], "Merge pull request #2165 from a/b"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
