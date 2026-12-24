"""test_gate_repos_t64_0b.py -- ENC-TSK-T64-0B: deploy_decide no longer reads ALLOWED_REPOS.

The deploy gate serves one repo until W4 names a registry mark for it, whatever the environment says.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "shared_layer", "python"))
os.environ["ALLOWED_REPOS"] = "NX-2021-L/enceladus,NX-2021-L/finance"  # a stale value must change nothing
import lambda_function  # noqa: E402


class GateRepos(unittest.TestCase):
    def test_gate_serves_enceladus_only_whatever_the_environment_says(self):
        self.assertTrue(lambda_function._gate_repo_allowed("NX-2021-L", "enceladus"))
        self.assertTrue(lambda_function._gate_repo_allowed("nx-2021-l", "Enceladus"))
        self.assertFalse(lambda_function._gate_repo_allowed("NX-2021-L", "finance"))
        self.assertFalse(lambda_function._gate_repo_allowed("NX-2021-L", "nana"))

    def test_no_allowed_repos_attribute_or_environment_read(self):
        self.assertFalse(hasattr(lambda_function, "ALLOWED_REPOS"))
        with open(os.path.join(os.path.dirname(__file__), "lambda_function.py"), encoding="utf-8") as fh:
            self.assertNotIn('environ.get("ALLOWED_REPOS"', fh.read())

    def test_three_handlers_refuse_another_repo_before_acting(self):
        import inspect
        src = inspect.getsource(lambda_function)
        self.assertEqual(src.count("_gate_repo_allowed(owner, repo_name)"), 3)


if __name__ == "__main__":
    unittest.main()
