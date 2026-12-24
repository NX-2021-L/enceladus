"""ENC-TSK-U34: the rules of the repo_add card and create-or-adopt. No network."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "python"))

from enceladus_shared import code_repos as cr  # noqa: E402
from enceladus_shared import repo_add as ra  # noqa: E402

ORG = "acme"
P = {"repo": "acme/new-app"}


class GitHub:
    """Answers in order; records every call."""

    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []

    def __call__(self, method, path, body):
        self.calls.append((method, path, body))
        return self.answers.pop(0)


def _repo(name="new-app", private=True):
    return {"full_name": f"acme/{name}", "private": private, "html_url": f"https://github.com/acme/{name}"}


class PayloadTests(unittest.TestCase):
    def test_good(self):
        for p in (P, {**P, "private": False}, {**P, "description": "one line", "tied_to_other_people": True}):
            self.assertEqual(ra.validate_payload(p), "")

    def test_refused(self):
        for p in (None, [], {}, {"repo": "new-app"}, {"repo": "acme/"}, {"repo": "acme/.."}, {"repo": "acme/."},
                  {"repo": "acme/a/b"}, {"repo": "acme/a?x=1"}, {"repo": "acme/a b"}, {"repo": "acme/x.git"}, {"repo": "acme/x\n"},
                  {"repo": "https://github.com/acme/x"}, {"repo": 7}, {**P, "private": "no"}, {**P, "private": None},
                  {**P, "tied_to_other_people": 1}, {**P, "description": "a\nb"}, {**P, "description": "x" * 201},
                  {**P, "merge_mark": "when_green"}, {**P, "write": True}, {**P, "delete": True}):
            self.assertNotEqual(ra.validate_payload(p), "", p)

    def test_placement(self):
        reg = {"acme/old": {"project_id": "alpha", "entry": {}}}
        self.assertEqual(ra.placement_problem(P, ORG, reg), "")
        self.assertEqual(ra.placement_problem(P, "ACME", reg), "")
        self.assertIn("alpha", ra.placement_problem({"repo": "Acme/OLD"}, ORG, reg))
        self.assertNotEqual(ra.placement_problem({"repo": "other/new"}, ORG, reg), "")
        self.assertNotEqual(ra.placement_problem(P, "", reg), "")

    def test_entry_is_valid_and_never_gives_a_merge(self):
        for tied in (False, True):
            entry, problems = cr.validate_entry(ra.registry_entry({**P, "tied_to_other_people": tied}, "acme/new-app"))
            self.assertEqual(problems, [])
            self.assertEqual(cr.effective_merge_mark(entry), "io_word")
            self.assertEqual(entry["read_class"], "excluded" if tied else "readable")

    def test_the_entry_carries_no_switch_that_widens_what_agents_may_do(self):
        # merges by a mark, a working branch for them, and any deploy switch are io's own later change
        self.assertEqual(set(ra.registry_entry(P, "acme/new-app")), {"repo", "read_class", "write", "tied_to_other_people"})
        self.assertEqual(ra.PAYLOAD_FIELDS, ("repo", "private", "description", "tied_to_other_people"))

    def test_the_card_says_public_loudly(self):
        self.assertEqual(ra.card_text(P, "alpha")["visibility"], "private")
        self.assertIn("PUBLIC", ra.card_text({**P, "private": False}, "alpha")["visibility"])
        self.assertEqual(ra.card_title(P), "Add private repository acme/new-app")
        self.assertIn("PUBLIC", ra.card_title({**P, "private": False}))

    def test_the_card_always_says_what_agents_get_and_what_is_missing(self):
        card = ra.card_text(P, "alpha")
        self.assertIn("already there", card["agents_may"])
        self.assertIn("with a README", card["what_happens"])
        self.assertIn("without branch rules or a deploy gate", card["protection"])
        self.assertTrue(card["tied_to_other_people"].startswith("no"))
        self.assertTrue(ra.card_text({**P, "tied_to_other_people": True}, "alpha")["tied_to_other_people"].startswith("yes"))


class EnsureTests(unittest.TestCase):
    def test_creates_private_by_default(self):
        gh = GitHub((404, {}), (201, _repo()))
        self.assertEqual(ra.ensure(gh, P), {"repo": "acme/new-app", "created": True, "private": True, "url": "https://github.com/acme/new-app"})
        self.assertEqual(gh.calls[1], ("POST", "/orgs/acme/repos", {"name": "new-app", "private": True, "auto_init": True}))

    def test_an_existing_repository_is_adopted_and_never_written(self):
        for there, card in ((True, P), (True, {**P, "private": False}), (False, {**P, "private": False})):
            gh = GitHub((200, _repo(private=there)))
            made = ra.ensure(gh, card)
            self.assertEqual((made["created"], made["private"]), (False, there))
            self.assertEqual([c[0] for c in gh.calls], ["GET"])

    def test_a_retry_cannot_adopt_the_public_repository_a_create_was_refused_for(self):
        with self.assertRaises(ra.RepoAddError) as first:
            ra.ensure(GitHub((404, {}), (201, _repo(private=False))), P)
        with self.assertRaises(ra.RepoAddError) as retry:
            ra.ensure(GitHub((200, _repo(private=False))), P)
        self.assertEqual((first.exception.code, retry.exception.code), ("VISIBILITY_NOT_HONORED", "VISIBILITY_MISMATCH"))

    def test_every_failure_is_named(self):
        for answers, code in (
            ([(503, {})], "GITHUB_READ_FAILED"),
            ([(200, _repo("renamed"))], "REPO_NAME_MISMATCH"),
            ([(200, {"full_name": "acme/new-app"})], "GITHUB_UNEXPECTED"),
            ([(404, {}), (403, {"message": "Resource not accessible by integration"})], "CREATE_NOT_PERMITTED"),
            ([(404, {}), (422, {"message": "Repository creation failed.", "errors": [{"message": "name already exists on this account"}]})], "REPO_NOT_VISIBLE"),
            ([(404, {}), (503, {"error": "timeout"})], "CREATE_FAILED"),
            ([(404, {}), (201, _repo(private=False))], "VISIBILITY_NOT_HONORED"),
        ):
            with self.assertRaises(ra.RepoAddError) as ctx:
                ra.ensure(GitHub(*answers), P)
            self.assertEqual(ctx.exception.code, code)

    def test_only_a_read_and_a_create_exist(self):
        src = open(ra.__file__, encoding="utf-8").read()
        for verb in ('"DELETE"', '"PATCH"', '"PUT"'):
            self.assertNotIn(verb, src)


if __name__ == "__main__":
    unittest.main()
