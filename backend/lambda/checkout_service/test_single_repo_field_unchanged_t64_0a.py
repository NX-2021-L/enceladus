"""The single project `repo` field still serves the checkout service unchanged.

ENC-TSK-T64-0A (BRD DOC-DAA271DB76AF 5.2): a project record gains `code_repos`, but the checkout
service keeps reading the one `repo` field, with its existing parent and child fallback. The
registry's no-inheritance rule (D-18) applies to the new paths only, so this pins the old shape.
"""

import importlib.util
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "shared_layer", "python"))

_SPEC = importlib.util.spec_from_file_location(
    "checkout_service_t64_0a", os.path.join(os.path.dirname(__file__), "lambda_function.py"))
checkout_service = importlib.util.module_from_spec(_SPEC)
assert _SPEC and _SPEC.loader
_SPEC.loader.exec_module(checkout_service)


def _item(**fields):
    return {"Item": {k: {"S": v} for k, v in fields.items()}}


class SingleRepoFieldTests(unittest.TestCase):
    def test_repo_field_resolves_and_code_repos_is_ignored(self):
        ddb = MagicMock()
        ddb.get_item.return_value = {"Item": {
            "repo": {"S": "https://github.com/acme/alpha"},
            "code_repos": {"L": [{"M": {"repo": {"S": "acme/other"}, "read_class": {"S": "readable"},
                                        "write": {"BOOL": True}}}]},
        }}
        with patch.object(checkout_service, "_ddb", ddb):
            self.assertEqual(checkout_service._resolve_github_repo("alpha"), ("acme", "alpha"))
        # the lookup still asks only for the two attributes it always read
        self.assertEqual(ddb.get_item.call_args.kwargs["ProjectionExpression"], "repo, parent")

    def test_parent_fallback_is_unchanged(self):
        ddb = MagicMock()
        ddb.get_item.side_effect = [_item(parent="p"), _item(repo="acme/parent-repo")]
        with patch.object(checkout_service, "_ddb", ddb):
            self.assertEqual(checkout_service._resolve_github_repo("child"), ("acme", "parent-repo"))

    def test_task_override_is_unchanged(self):
        with patch.object(checkout_service, "_ddb", MagicMock()):
            self.assertEqual(
                checkout_service._resolve_task_github_repo({"github_repo": "acme/override"}, "alpha"),
                ("acme", "override"))

    def test_the_old_resolvers_do_not_read_the_registry(self):
        # ENC-TSK-T66-0B: the pull request desk writes (desk_writes.py) do read the registry, on purpose and
        # only on their own paths. What this pins is that the two resolvers the checkout and advance paths
        # use are still the single-field ones.
        import inspect

        for fn in (checkout_service._resolve_github_repo, checkout_service._resolve_task_github_repo):
            self.assertNotIn("code_repos", inspect.getsource(fn))
            self.assertNotIn("_code_repos", inspect.getsource(fn))
        advance_src = inspect.getsource(checkout_service._handle_advance)
        self.assertNotIn("code_repos", advance_src)
        self.assertNotIn("_desk_writes", advance_src)


if __name__ == "__main__":
    unittest.main()
