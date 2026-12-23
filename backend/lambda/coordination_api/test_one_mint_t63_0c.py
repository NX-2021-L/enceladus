"""ENC-TSK-T63-0C: coordination_api calls the one shared installation-token mint with a scope.

BRD DOC-DAA271DB76AF 5.1 / D-09. The function's own App JWT and token exchange are gone. The
io-queue reads (GET actions/runs, GET pending_deployments) ask for `actions: read` on the one
repository they read, nothing wider. No AWS, no network, no credential: the shared mint is
replaced by a recorder and GitHub by a canned response.
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import sys
import unittest
from unittest.mock import patch

HERE = pathlib.Path(__file__).resolve().parent

_spec = importlib.util.spec_from_file_location("coordination_lambda_t63_0c", HERE / "lambda_function.py")
coord = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = coord
_spec.loader.exec_module(coord)


class _Resp:
    status = 200

    def __init__(self, payload):
        self._raw = json.dumps(payload).encode()

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class ScopedQueueReadTests(unittest.TestCase):
    def test_the_function_carries_no_mint_of_its_own(self):
        text = (HERE / "lambda_function.py").read_text(encoding="utf-8")
        self.assertNotIn("access_tokens", text)
        self.assertFalse(hasattr(coord, "_generate_github_app_jwt"))
        self.assertFalse(hasattr(coord, "_get_github_private_key"))

    def test_the_queue_token_is_scoped_to_actions_read_on_the_one_repo(self):
        with patch.object(coord, "GITHUB_APP_ID", "12345"), \
             patch.object(coord, "GITHUB_INSTALLATION_ID", "67890"), \
             patch.object(coord, "GITHUB_QUEUE_REPO", "NX-2021-L/enceladus"), \
             patch.object(coord, "_shared_get_installation_token", return_value="fake-token") as mint:
            token = coord._get_github_installation_token()
        self.assertEqual(token, "fake-token")
        config = mint.call_args[0][0]
        self.assertEqual((config.app_id, config.installation_id), ("12345", "67890"))
        self.assertEqual(
            mint.call_args[1]["scope"],
            {"repositories": ["enceladus"], "permissions": {"actions": "read"}},
        )

    def test_the_paused_approvals_read_still_returns_runs_with_the_scoped_token(self):
        runs = {"workflow_runs": [{"id": 7, "html_url": "https://example.invalid/run/7", "name": "promote"}]}
        pending = [{"environment": {"name": "v3-prod"}}]
        responses = [_Resp(runs), _Resp(pending)]
        seen_auth = []

        def fake_urlopen(req, timeout=0):
            seen_auth.append(req.get_method())
            return responses.pop(0)

        with patch.object(coord, "GITHUB_APP_ID", "12345"), \
             patch.object(coord, "GITHUB_INSTALLATION_ID", "67890"), \
             patch.object(coord, "_shared_get_installation_token", return_value="fake-token") as mint, \
             patch.object(coord, "_is_cognito_session", return_value=True), \
             patch.object(coord.urllib.request, "urlopen", side_effect=fake_urlopen):
            resp = coord._handle_queue_paused_approvals({}, {"token_use": "id"})
        self.assertEqual(resp["statusCode"], 200)
        body = json.loads(resp["body"])
        self.assertEqual(body["count"], 1)
        self.assertEqual(seen_auth, ["GET", "GET"])  # read-only: no write-capable call
        self.assertEqual(mint.call_count, 2)
        for call in mint.call_args_list:
            self.assertEqual(call[1]["scope"]["permissions"], {"actions": "read"})


if __name__ == "__main__":
    unittest.main()
