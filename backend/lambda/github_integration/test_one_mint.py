"""test_one_mint.py -- ENC-TSK-T63-0C (BRD DOC-DAA271DB76AF 5.1, finding 3, D-09).

github_integration no longer carries its own installation-token mint. It calls the
shared one with a scope, and the build vendors the shared package files the mint
needs because the function has no layer. These tests hold both halves:

  * every call site asks for the narrowest scope its call needs, and
  * the packaged function cold-starts: with only the vendored files on the import
    path, lambda_function imports and enceladus_shared resolves to the vendored copy.

No network, no credential, no AWS.

Run: python3 -m pytest test_one_mint.py -v
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))

os.environ.setdefault("GITHUB_APP_ID", "12345")
os.environ.setdefault("GITHUB_INSTALLATION_ID", "67890")
os.environ.setdefault("ALLOWED_REPOS", "NX-2021-L/enceladus")
os.environ.setdefault("COORDINATION_INTERNAL_API_KEY", "valid-key")

_spec = importlib.util.spec_from_file_location("github_integration_one_mint", os.path.join(HERE, "lambda_function.py"))
gi = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gi)


class _Resp:
    def __init__(self, payload):
        self._raw = json.dumps(payload).encode()

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class ScopeAtEachCallSiteTests(unittest.TestCase):
    """The scope handed to the shared mint, per call. Token values are fake and never logged."""

    def _scope_for(self, fn, *args, **kwargs):
        with patch.object(gi, "get_installation_token", return_value="fake-token") as mint, \
             patch.object(gi.urllib.request, "urlopen", return_value=_Resp({"data": {}, "sha": "a" * 40, "status": "ahead", "commit": {}})):
            try:
                fn(*args, **kwargs)
            except Exception:  # the call's own result is not under test, only the mint request
                pass
        self.assertEqual(mint.call_count, 1)
        _config, = mint.call_args[0]
        return mint.call_args[1]["scope"]

    def test_create_issue_asks_for_issues_write_on_that_repo(self):
        scope = self._scope_for(gi._github_create_issue, "NX-2021-L", "enceladus", "t", "b")
        self.assertEqual(scope, {"repositories": ["enceladus"], "permissions": {"issues": "write"}})

    def test_commit_validate_asks_for_contents_read_on_that_repo(self):
        event = {
            "requestContext": {"http": {"method": "GET", "path": "/api/v1/github/commits/validate"}},
            "headers": {"x-coordination-internal-key": "valid-key"},
            "queryStringParameters": {"owner": "NX-2021-L", "repo": "enceladus", "sha": "a" * 40},
        }
        scope = self._scope_for(gi._handle_validate_commit, event, {})
        self.assertEqual(scope, {"repositories": ["enceladus"], "permissions": {"contents": "read"}})

    def test_compare_main_asks_for_contents_read_on_that_repo(self):
        event = {"queryStringParameters": {"owner": "NX-2021-L", "repo": "enceladus", "sha": "a" * 40}}
        scope = self._scope_for(gi._handle_compare_main, event, {})
        self.assertEqual(scope, {"repositories": ["enceladus"], "permissions": {"contents": "read"}})

    def test_graphql_reads_default_to_organization_projects_read_on_the_allowed_repos(self):
        scope = self._scope_for(gi._graphql_request, "query { viewer { login } }")
        self.assertEqual(scope, {"repositories": ["enceladus"], "permissions": {"organization_projects": "read"}})

    def test_graphql_writes_carry_the_write_set_and_the_named_repo(self):
        scope = self._scope_for(
            gi._graphql_request,
            "mutation { x }",
            permissions=gi._GQL_WRITE_PERMISSIONS,
            repositories=["enceladus"],
        )
        self.assertEqual(
            scope,
            {"repositories": ["enceladus"], "permissions": {"organization_projects": "write", "issues": "read"}},
        )

    def test_no_request_to_the_access_token_endpoint_is_made_by_this_module(self):
        with open(os.path.join(HERE, "lambda_function.py"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn("access_tokens", text)
        self.assertNotIn("_generate_app_jwt", text)


class PackagedColdStartTests(unittest.TestCase):
    """Simulate the _build.yml packaging of this function and import it as Lambda would."""

    @staticmethod
    def _package(workdir: str) -> None:
        for name in os.listdir(HERE):
            full = os.path.join(HERE, name)
            if os.path.isfile(full) and name not in {".build_extras"} and not name.startswith("test_"):
                shutil.copy2(full, os.path.join(workdir, name))
        with open(os.path.join(HERE, ".build_extras"), encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                src, _, dest = line.partition(" => ")
                src = src.strip()
                dest = dest.strip() or os.path.basename(src)
                assert not dest.startswith("/") and ".." not in dest.split("/"), dest
                assert os.path.isfile(os.path.join(REPO_ROOT, src)), f"missing vendored source {src}"
                os.makedirs(os.path.dirname(os.path.join(workdir, dest)) or workdir, exist_ok=True)
                shutil.copy2(os.path.join(REPO_ROOT, src), os.path.join(workdir, dest))

    def test_the_packaged_function_imports_with_only_its_own_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._package(tmp)
            self.assertTrue(os.path.isfile(os.path.join(tmp, "enceladus_shared", "github_app_auth.py")))
            code = (
                "import enceladus_shared, enceladus_shared.github_app_auth as m, lambda_function, os, sys;"
                "import enceladus_shared.code_repos, code_snapshot;"  # ENC-TSK-T64-0C: the fill's registry reader
                "print(os.path.dirname(os.path.abspath(enceladus_shared.__file__)));"
                "print(hasattr(m, 'get_installation_token'))"
            )
            env = {
                **os.environ,
                "PYTHONPATH": tmp,  # the shared layer's source path is NOT on it
                "GITHUB_APP_ID": "12345",
                "GITHUB_INSTALLATION_ID": "67890",
            }
            proc = subprocess.run([sys.executable, "-c", code], cwd=tmp, env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr[-800:])
            lines = proc.stdout.strip().splitlines()
            self.assertEqual(os.path.realpath(lines[-2]), os.path.realpath(os.path.join(tmp, "enceladus_shared")))
            self.assertEqual(lines[-1], "True")


if __name__ == "__main__":
    unittest.main()
