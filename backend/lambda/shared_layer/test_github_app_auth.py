"""test_github_app_auth.py — Unit tests for enceladus_shared.github_app_auth.

ENC-TSK-O07 (ENC-ISS-621 C4): covers the hardened semantics extracted from
the four lambdas' duplicated GitHub App JWT / installation-token minting —
the 401/403 re-mint-and-retry with a 60s token-age floor, the expires_at
-driven cache expiry (with now+3600 fallback), and the structured
github_validation_fail / mint logging.

ENC-TSK-T63-0B (BRD DOC-DAA271DB76AF 5.1 / D-09) adds the scoped mint: scope
validation and the fail-closed errors, the request body, the cache key, the log
line, and ScopeCallSiteGuardTests, which fails the build when a call site added
by ENC-PLN-109 passes no scope.

Run:
    python3 -m unittest discover -s backend/lambda/shared_layer -p 'test_github_app_auth.py' -v
"""

from __future__ import annotations

import ast
import io
import json
import os
import sys
import time
import unittest
import urllib.error
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "python"))

from enceladus_shared import github_app_auth as gha  # noqa: E402


def _config(**overrides) -> "gha.GitHubAppConfig":
    defaults = dict(
        app_id="12345",
        installation_id="67890",
        private_key_secret="devops/github-app/test-key",
        region="us-west-2",
        api_base="https://api.github.com",
    )
    defaults.update(overrides)
    return gha.GitHubAppConfig(**defaults)


class ParseExpiresAtTests(unittest.TestCase):
    def test_valid_iso8601_z_suffix_parses(self):
        epoch = gha._parse_expires_at("2020-01-22T19:33:11Z")
        self.assertAlmostEqual(epoch, 1579721591.0, delta=1)

    def test_missing_falls_back_to_now_plus_3600(self):
        before = time.time()
        epoch = gha._parse_expires_at(None)
        after = time.time()
        self.assertGreaterEqual(epoch, before + gha._FALLBACK_TOKEN_TTL_S)
        self.assertLessEqual(epoch, after + gha._FALLBACK_TOKEN_TTL_S)

    def test_unparseable_falls_back_to_now_plus_3600(self):
        before = time.time()
        epoch = gha._parse_expires_at("not-a-timestamp")
        after = time.time()
        self.assertGreaterEqual(epoch, before + gha._FALLBACK_TOKEN_TTL_S)
        self.assertLessEqual(epoch, after + gha._FALLBACK_TOKEN_TTL_S)


class GenerateAppJwtTests(unittest.TestCase):
    def test_raises_when_jwt_unavailable(self):
        with patch.object(gha, "_JWT_AVAILABLE", False):
            with self.assertRaises(ValueError):
                gha.generate_app_jwt(_config())

    def test_raises_when_app_id_missing(self):
        with self.assertRaises(ValueError):
            gha.generate_app_jwt(_config(app_id=""))

    @patch.object(gha, "_get_private_key", return_value="fake-pem")
    def test_encodes_iss_as_string_with_expected_claims(self, _mock_key):
        with patch.object(gha, "jwt") as mock_jwt:
            mock_jwt.encode.return_value = "signed.jwt.token"
            token = gha.generate_app_jwt(_config(app_id="999"))
        self.assertEqual(token, "signed.jwt.token")
        payload = mock_jwt.encode.call_args[0][0]
        self.assertEqual(payload["iss"], "999")
        self.assertLess(payload["iat"], int(time.time()))
        self.assertGreater(payload["exp"], int(time.time()))


class MintInstallationTokenTests(unittest.TestCase):
    def test_raises_when_installation_id_missing(self):
        with self.assertRaises(ValueError):
            gha._mint_installation_token(_config(installation_id=""))

    @patch.object(gha, "generate_app_jwt", return_value="app-jwt")
    def test_logs_expires_at_and_permission_keys_only(self, _mock_jwt):
        resp = MagicMock()
        resp.__enter__.return_value = resp
        resp.__exit__.return_value = False
        resp.read.return_value = (
            b'{"token": "ghs_abc", "expires_at": "2020-01-22T19:33:11Z", '
            b'"permissions": {"contents": "read", "issues": "write"}}'
        )
        with patch.object(gha.urllib.request, "urlopen", return_value=resp), \
             patch.object(gha, "logger") as mock_logger:
            entry = gha._mint_installation_token(_config())

        self.assertEqual(entry["token"], "ghs_abc")
        self.assertAlmostEqual(entry["expires_at_epoch"], 1579721591.0, delta=1)

        info_call = mock_logger.info.call_args
        self.assertIn("github_app_token_minted", info_call[0][0])
        logged_expires_at, logged_perm_keys = info_call[0][1], info_call[0][2]
        self.assertEqual(logged_expires_at, "2020-01-22T19:33:11Z")
        # Keys only, sorted — values ("read"/"write") must never appear.
        self.assertEqual(logged_perm_keys, ["contents", "issues"])
        for call in mock_logger.info.call_args_list:
            self.assertNotIn("read", call[0])
            self.assertNotIn("write", call[0])

    @patch.object(gha, "generate_app_jwt", return_value="app-jwt")
    def test_fallback_expiry_when_expires_at_absent(self, _mock_jwt):
        resp = MagicMock()
        resp.__enter__.return_value = resp
        resp.__exit__.return_value = False
        resp.read.return_value = b'{"token": "ghs_abc"}'
        before = time.time()
        with patch.object(gha.urllib.request, "urlopen", return_value=resp):
            entry = gha._mint_installation_token(_config())
        self.assertGreaterEqual(entry["expires_at_epoch"], before + gha._FALLBACK_TOKEN_TTL_S)


class TokenCacheTests(unittest.TestCase):
    def _entry(self, token="tok", age_s=0.0, ttl_s=3600.0):
        now = time.time()
        return {"token": token, "minted_at": now - age_s, "expires_at_epoch": now - age_s + ttl_s}

    def setUp(self):
        gha._token_cache.clear()

    def tearDown(self):
        gha._token_cache.clear()

    @patch.object(gha, "_mint_installation_token")
    def test_mints_once_and_serves_cache_within_buffer(self, mock_mint):
        mock_mint.return_value = self._entry()
        config = _config()
        first = gha.get_installation_token(config)
        second = gha.get_installation_token(config)
        self.assertEqual(first, "tok")
        self.assertEqual(second, "tok")
        mock_mint.assert_called_once()

    @patch.object(gha, "_mint_installation_token")
    def test_remints_once_past_refresh_buffer(self, mock_mint):
        # expires_at_epoch within the 300s refresh buffer of "now" -> stale.
        stale_entry = self._entry(age_s=3400.0, ttl_s=3600.0)  # 200s of life left
        fresh_entry = self._entry(token="tok2")
        mock_mint.side_effect = [stale_entry, fresh_entry]
        config = _config()
        first = gha.get_installation_token(config)
        second = gha.get_installation_token(config)
        self.assertEqual(first, "tok")
        self.assertEqual(second, "tok2")
        self.assertEqual(mock_mint.call_count, 2)

    @patch.object(gha, "_mint_installation_token")
    def test_force_refresh_always_remints(self, mock_mint):
        mock_mint.return_value = self._entry()
        config = _config()
        gha.get_installation_token(config)
        gha.get_installation_token(config, force_refresh=True)
        self.assertEqual(mock_mint.call_count, 2)


class GithubRequestRetryTests(unittest.TestCase):
    def setUp(self):
        gha._token_cache.clear()

    def tearDown(self):
        gha._token_cache.clear()

    def _old_entry(self, token="tok-old"):
        now = time.time()
        return {"token": token, "minted_at": now - 120, "expires_at_epoch": now + 3000}

    def _fresh_entry(self, token="tok-new"):
        now = time.time()
        return {"token": token, "minted_at": now, "expires_at_epoch": now + 3600}

    @patch.object(gha, "_do_request")
    @patch.object(gha, "_mint_installation_token")
    def test_200_makes_a_single_call_no_retry(self, mock_mint, mock_do_request):
        mock_mint.return_value = self._old_entry()
        mock_do_request.return_value = (200, {"sha": "a" * 40})
        status, body = gha.github_request(_config(), "GET", "/repos/o/r/commits/x")
        self.assertEqual(status, 200)
        self.assertEqual(mock_do_request.call_count, 1)
        mock_mint.assert_called_once()  # one mint, no re-mint

    @patch.object(gha, "_do_request")
    @patch.object(gha, "_mint_installation_token")
    @patch.object(gha, "_log_validation_fail")
    def test_401_past_age_floor_remints_and_retries_once(
        self, mock_log, mock_mint, mock_do_request
    ):
        mock_mint.side_effect = [self._old_entry(), self._fresh_entry()]
        mock_do_request.side_effect = [(401, {"message": "Bad credentials"}), (200, {"ok": True})]

        status, body = gha.github_request(
            _config(), "GET", "/repos/o/r/commits/x", repo="o/r", sha="x" * 40
        )

        self.assertEqual(status, 200)
        self.assertEqual(mock_do_request.call_count, 2)  # original + single retry
        self.assertEqual(mock_mint.call_count, 2)  # one mint + exactly one re-mint
        mock_log.assert_called_once()
        args = mock_log.call_args[0]
        self.assertEqual(args[0], "/repos/o/r/commits/x")  # endpoint
        self.assertEqual(args[1], 401)  # status
        self.assertGreaterEqual(args[3], gha._REMINT_AGE_FLOOR_S)  # token_age_s
        self.assertEqual(args[4], "o/r")  # repo
        self.assertEqual(args[5], "x" * 40)  # sha

    @patch.object(gha, "_do_request")
    @patch.object(gha, "_mint_installation_token")
    @patch.object(gha, "_log_validation_fail")
    def test_401_under_age_floor_does_not_remint_or_loop(
        self, mock_log, mock_mint, mock_do_request
    ):
        mock_mint.return_value = self._fresh_entry()  # token minted "now" — under the floor
        mock_do_request.return_value = (401, {"message": "Bad credentials"})

        status, body = gha.github_request(_config(), "GET", "/repos/o/r/commits/x")

        self.assertEqual(status, 401)
        self.assertEqual(mock_do_request.call_count, 1)  # no retry
        mock_mint.assert_called_once()  # no re-mint
        mock_log.assert_called_once()

    @patch.object(gha, "_do_request")
    @patch.object(gha, "_mint_installation_token")
    @patch.object(gha, "_log_validation_fail")
    def test_persistent_401_after_retry_never_loops(self, mock_log, mock_mint, mock_do_request):
        """Both the original and the retried call fail — at most one re-mint,
        exactly two calls total, and the function returns rather than looping."""
        mock_mint.side_effect = [self._old_entry(), self._fresh_entry()]
        mock_do_request.side_effect = [
            (403, {"message": "first"}),
            (403, {"message": "second"}),
        ]

        status, body = gha.github_request(_config(), "GET", "/repos/o/r/commits/x")

        self.assertEqual(status, 403)
        self.assertEqual(mock_do_request.call_count, 2)
        self.assertEqual(mock_mint.call_count, 2)
        self.assertEqual(mock_log.call_count, 2)  # one log per failed attempt



# ---------------------------------------------------------------------------
# ENC-TSK-T63-0B: scoped mint
# ---------------------------------------------------------------------------

_SECRET_TOKEN = "ghs_THIS_MUST_NEVER_BE_LOGGED"
_SCOPE = {"repositories": ["enceladus"], "permissions": {"contents": "read"}}


def _urlopen_response(payload: dict) -> MagicMock:
    resp = MagicMock()
    resp.__enter__.return_value = resp
    resp.__exit__.return_value = False
    resp.read.return_value = json.dumps(payload).encode("utf-8")
    return resp


def _mint_payload(**overrides) -> dict:
    payload = {
        "token": _SECRET_TOKEN,
        "expires_at": "2030-01-01T00:00:00Z",
        "permissions": {"contents": "read", "metadata": "read"},
        "repository_selection": "selected",
        "repositories": [{"name": "enceladus"}],
    }
    payload.update(overrides)
    return payload


class NormalizeScopeTests(unittest.TestCase):
    def test_none_stays_none(self):
        self.assertIsNone(gha.normalize_scope(None))

    def test_normalizes_case_order_and_duplicates(self):
        a = gha.normalize_scope(
            {"repositories": ["Finance", "enceladus", "FINANCE"],
             "permissions": {"Contents": "READ", "issues": "write"}}
        )
        b = gha.normalize_scope(
            {"repositories": ["enceladus", "finance"],
             "permissions": {"issues": "write", "contents": "read"}}
        )
        self.assertEqual(a, b)
        self.assertEqual(hash(a), hash(b))
        self.assertEqual(a.repositories, ("enceladus", "finance"))
        self.assertEqual(a.permissions, (("contents", "read"), ("issues", "write")))

    def test_accepts_an_installation_scope(self):
        scope = gha.normalize_scope(_SCOPE)
        self.assertEqual(gha.normalize_scope(scope), scope)

    def test_rejects_empty_or_malformed_repositories(self):
        for repos in ([], None, "enceladus", ["owner/enceladus"], [""], [3], ["bad name"]):
            with self.subTest(repos=repos):
                with self.assertRaises(gha.InvalidScopeError):
                    gha.normalize_scope({"repositories": repos, "permissions": {"contents": "read"}})

    def test_rejects_empty_or_malformed_permissions(self):
        for perms in ({}, None, [("contents", "read")], {"contents": "execute"}, {"contents": 1}):
            with self.subTest(perms=perms):
                with self.assertRaises(gha.InvalidScopeError):
                    gha.normalize_scope({"repositories": ["enceladus"], "permissions": perms})

    def test_rejects_non_mapping_scope(self):
        with self.assertRaises(gha.InvalidScopeError):
            gha.normalize_scope(["enceladus"])

    def test_permission_outside_the_grid_fails_closed_with_a_named_error(self):
        for perms in ({"administration": "read"}, {"contents": "admin"}, {"metadata": "write"},
                      {"contents": "read", "secrets": "read"}):
            with self.subTest(perms=perms):
                with self.assertRaises(gha.PermissionOutsideGridError):
                    gha.normalize_scope({"repositories": ["enceladus"], "permissions": perms})

    def test_every_scope_error_is_a_value_error(self):
        # Existing callers catch ValueError from the mint; they keep catching it.
        for exc in (gha.InvalidScopeError, gha.PermissionOutsideGridError,
                    gha.ScopeNotHonoredError, gha.ScopedMintRefusedError):
            self.assertTrue(issubclass(exc, gha.GitHubScopeError))
            self.assertTrue(issubclass(exc, ValueError))

    def test_grid_has_no_administration(self):
        self.assertNotIn("administration", gha.APP_PERMISSION_GRID)
        self.assertEqual(gha.APP_PERMISSION_GRID["metadata"], "read")


class ScopedMintTests(unittest.TestCase):
    def setUp(self):
        gha._token_cache.clear()

    def tearDown(self):
        gha._token_cache.clear()

    def _mint(self, scope, payload=None):
        resp = _urlopen_response(payload or _mint_payload())
        with patch.object(gha, "generate_app_jwt", return_value="app-jwt"), \
             patch.object(gha.urllib.request, "urlopen", return_value=resp) as mock_open, \
             patch.object(gha, "logger") as mock_logger:
            entry = gha._mint_installation_token(_config(), gha.normalize_scope(scope))
        return entry, mock_open, mock_logger

    def test_scoped_mint_posts_the_scope_in_the_body(self):
        entry, mock_open, _ = self._mint(_SCOPE)
        self.assertEqual(entry["token"], _SECRET_TOKEN)
        req = mock_open.call_args[0][0]
        self.assertEqual(req.get_method(), "POST")
        self.assertEqual(
            json.loads(req.data),
            {"repositories": ["enceladus"], "permissions": {"contents": "read"}},
        )
        self.assertEqual(req.get_header("Content-type"), "application/json")

    def test_unscoped_mint_posts_no_body(self):
        resp = _urlopen_response(_mint_payload())
        with patch.object(gha, "generate_app_jwt", return_value="app-jwt"), \
             patch.object(gha.urllib.request, "urlopen", return_value=resp) as mock_open:
            gha._mint_installation_token(_config())
        req = mock_open.call_args[0][0]
        self.assertIsNone(req.data)
        self.assertIsNone(req.get_header("Content-type"))

    def test_scoped_log_line_has_repo_count_and_permission_keys_and_no_token(self):
        scope = {"repositories": ["enceladus", "finance"],
                 "permissions": {"contents": "read", "issues": "write"}}
        payload = _mint_payload(
            permissions={"contents": "read", "issues": "write", "metadata": "read"},
            repositories=[{"name": "enceladus"}, {"name": "finance"}],
        )
        _, _, mock_logger = self._mint(scope, payload)
        info = mock_logger.info.call_args
        self.assertIn("github_app_token_minted", info[0][0])
        self.assertIn("repo_count=%d", info[0][0])
        self.assertEqual(info[0][2], ["contents", "issues", "metadata"])
        self.assertEqual(info[0][3], 2)
        self.assertEqual(info[0][4], ["contents", "issues"])
        for call in mock_logger.method_calls:
            rendered = " ".join(str(a) for a in call[1])
            self.assertNotIn(_SECRET_TOKEN, rendered)
            self.assertNotIn("write", [a for a in call[1] if isinstance(a, str)])

    def test_unscoped_log_line_is_unchanged(self):
        resp = _urlopen_response(_mint_payload())
        with patch.object(gha, "generate_app_jwt", return_value="app-jwt"), \
             patch.object(gha.urllib.request, "urlopen", return_value=resp), \
             patch.object(gha, "logger") as mock_logger:
            gha._mint_installation_token(_config())
        info = mock_logger.info.call_args[0]
        self.assertEqual(info[0], "github_app_token_minted expires_at=%s permission_keys=%s")
        self.assertEqual(len(info), 3)

    def test_permission_outside_grid_makes_no_network_call(self):
        with patch.object(gha, "_mint_installation_token") as mock_mint, \
             patch.object(gha.urllib.request, "urlopen") as mock_open:
            with self.assertRaises(gha.PermissionOutsideGridError):
                gha.get_installation_token(
                    _config(), {"repositories": ["enceladus"], "permissions": {"administration": "write"}}
                )
        mock_mint.assert_not_called()
        mock_open.assert_not_called()

    def test_response_wider_than_scope_is_discarded_and_never_cached(self):
        wide = _mint_payload(permissions={"contents": "write", "workflows": "write", "metadata": "read"})
        resp = _urlopen_response(wide)
        with patch.object(gha, "generate_app_jwt", return_value="app-jwt"), \
             patch.object(gha.urllib.request, "urlopen", return_value=resp), \
             patch.object(gha, "logger") as mock_logger:
            with self.assertRaises(gha.ScopeNotHonoredError) as ctx:
                gha.get_installation_token(_config(), _SCOPE)
        self.assertEqual(gha._token_cache, {})
        self.assertNotIn(_SECRET_TOKEN, str(ctx.exception))
        for call in mock_logger.method_calls:
            self.assertNotIn(_SECRET_TOKEN, " ".join(str(a) for a in call[1]))

    def test_response_for_all_repositories_is_not_honored(self):
        for override in ({"repository_selection": "all"}, {"repositories": [{"name": "finance"}]}):
            with self.subTest(override=override):
                with self.assertRaises(gha.ScopeNotHonoredError):
                    self._mint(_SCOPE, _mint_payload(**override))

    def test_metadata_read_is_the_only_unrequested_permission_allowed(self):
        entry, _, _ = self._mint(_SCOPE)  # payload carries metadata: read
        self.assertEqual(entry["token"], _SECRET_TOKEN)

    def test_http_422_on_a_scoped_mint_is_a_named_refusal(self):
        err = urllib.error.HTTPError(
            "https://api.github.com/x", 422, "Unprocessable", {}, io.BytesIO(b'{"message":"not found"}')
        )
        with patch.object(gha, "generate_app_jwt", return_value="app-jwt"), \
             patch.object(gha.urllib.request, "urlopen", side_effect=err):
            with self.assertRaises(gha.ScopedMintRefusedError):
                gha.get_installation_token(_config(), _SCOPE)

    def test_http_error_on_an_unscoped_mint_is_still_a_plain_value_error(self):
        err = urllib.error.HTTPError(
            "https://api.github.com/x", 422, "Unprocessable", {}, io.BytesIO(b'{"message":"nope"}')
        )
        with patch.object(gha, "generate_app_jwt", return_value="app-jwt"), \
             patch.object(gha.urllib.request, "urlopen", side_effect=err):
            with self.assertRaises(ValueError) as ctx:
                gha.get_installation_token(_config())
        self.assertNotIsInstance(ctx.exception, gha.GitHubScopeError)


# ---------------------------------------------------------------------------
# ENC-TSK-T98: the one all-repositories mode, exactly metadata read.
# ---------------------------------------------------------------------------

_LIST_SCOPE = {"repositories": "all", "permissions": {"metadata": "read"}}


class AllRepositoriesScopeTests(unittest.TestCase):
    def setUp(self):
        gha._token_cache.clear()

    def tearDown(self):
        gha._token_cache.clear()

    def test_the_exact_listing_scope_is_accepted_and_posts_a_permissions_only_body(self):
        norm = gha.normalize_scope(_LIST_SCOPE)
        self.assertTrue(norm.is_all_repositories)
        self.assertEqual(norm.request_body(), {"permissions": {"metadata": "read"}})
        self.assertTrue(gha.normalize_scope(gha.LIST_INSTALLATION_SCOPE).is_all_repositories)
        # idempotent on its own output
        self.assertIs(gha.normalize_scope(norm), norm)

    def test_all_with_any_other_permission_set_is_refused(self):
        for perms in (
            {"contents": "read"},
            {"metadata": "write"},
            {"metadata": "read", "contents": "read"},
            {"metadata": "read", "actions": "read"},
            {"contents": "read", "metadata": "write"},
            {},
            None,
        ):
            with self.assertRaises(gha.InvalidScopeError, msg=str(perms)):
                gha.normalize_scope({"repositories": "all", "permissions": perms})

    def test_the_existing_refusals_are_unchanged(self):
        for scope in (
            {"repositories": [], "permissions": {"metadata": "read"}},
            {"permissions": {"metadata": "read"}},
            {"repositories": None, "permissions": {"metadata": "read"}},
            {"repositories": "ALL", "permissions": {"metadata": "read"}},
            {"repositories": "enceladus", "permissions": {"metadata": "read"}},
            {"repositories": "*", "permissions": {"metadata": "read"}},
        ):
            with self.assertRaises(gha.InvalidScopeError, msg=str(scope)):
                gha.normalize_scope(scope)
        self.assertIsNone(gha.normalize_scope(None))  # scope=None stays the legacy unscoped call
        # a LIST holding one repo that is literally named "all" is still an ordinary named scope
        named = gha.normalize_scope({"repositories": ["all"], "permissions": {"metadata": "read"}})
        self.assertFalse(named.is_all_repositories)
        self.assertEqual(named.request_body(), {"repositories": ["all"], "permissions": {"metadata": "read"}})

    def test_a_tampered_all_scope_object_is_refused(self):
        bad = gha.InstallationScope(repositories=("@all",), permissions=(("contents", "read"),))
        with self.assertRaises(gha.InvalidScopeError):
            gha.normalize_scope(bad)

    def _mint(self, payload):
        resp = _urlopen_response(payload)
        with patch.object(gha, "generate_app_jwt", return_value="app-jwt"), \
             patch.object(gha.urllib.request, "urlopen", return_value=resp) as mock_open, \
             patch.object(gha, "logger") as mock_logger:
            entry = gha._mint_installation_token(_config(), gha.normalize_scope(_LIST_SCOPE))
        return entry, mock_open, mock_logger

    def test_the_mint_request_has_no_repositories_key(self):
        payload = _mint_payload(permissions={"metadata": "read"})
        payload["repository_selection"] = "all"
        payload.pop("repositories", None)
        entry, mock_open, _ = self._mint(payload)
        self.assertEqual(entry["token"], _SECRET_TOKEN)
        req = mock_open.call_args[0][0]
        self.assertEqual(json.loads(req.data), {"permissions": {"metadata": "read"}})

    def test_a_response_carrying_an_extra_permission_is_discarded(self):
        for perms in (
            {"metadata": "read", "contents": "read"},
            {"metadata": "read", "issues": "write"},
            {"metadata": "write"},
            {"contents": "read"},
            {},
        ):
            payload = _mint_payload(permissions=perms)
            payload["repository_selection"] = "all"
            payload.pop("repositories", None)
            with self.assertRaises(gha.ScopeNotHonoredError, msg=str(perms)):
                self._mint(payload)

    def test_repository_selection_all_is_accepted_in_this_mode_only(self):
        payload = _mint_payload(permissions={"metadata": "read"})
        payload["repository_selection"] = "all"
        payload.pop("repositories", None)
        self._mint(payload)  # accepted here
        wide = _mint_payload(permissions={"contents": "read", "metadata": "read"})
        wide["repository_selection"] = "all"
        with patch.object(gha, "generate_app_jwt", return_value="app-jwt"), \
             patch.object(gha.urllib.request, "urlopen", return_value=_urlopen_response(wide)):
            with self.assertRaises(gha.ScopeNotHonoredError):
                gha._mint_installation_token(_config(), gha.normalize_scope(_SCOPE))  # refused for a named scope

    def test_the_log_line_names_the_scope_and_never_the_token(self):
        payload = _mint_payload(permissions={"metadata": "read"})
        payload["repository_selection"] = "all"
        payload.pop("repositories", None)
        _, _, mock_logger = self._mint(payload)
        rendered = " ".join(
            str(a) for call in mock_logger.method_calls for a in call[1]
        ) + " " + " ".join(call[1][0] for call in mock_logger.method_calls if call[1])
        self.assertIn("all / metadata:read", rendered)
        self.assertNotIn(_SECRET_TOKEN, rendered)

    def test_the_listing_token_is_never_cached(self):
        payload = _mint_payload(permissions={"metadata": "read"})
        payload["repository_selection"] = "all"
        payload.pop("repositories", None)
        with patch.object(gha, "generate_app_jwt", return_value="app-jwt"), \
             patch.object(gha.urllib.request, "urlopen", side_effect=[_urlopen_response(payload), _urlopen_response(payload)]) as mock_open:
            t1 = gha.get_installation_token(_config(), scope=gha.LIST_INSTALLATION_SCOPE)
            t2 = gha.get_installation_token(_config(), scope=gha.LIST_INSTALLATION_SCOPE)
        self.assertEqual((t1, t2), (_SECRET_TOKEN, _SECRET_TOKEN))
        self.assertEqual(mock_open.call_count, 2)  # minted twice: nothing was kept
        self.assertEqual(gha._token_cache, {})

    def test_the_request_helper_refuses_the_listing_scope(self):
        with self.assertRaises(gha.InvalidScopeError):
            gha.github_request(_config(), "GET", "/installation/repositories", scope=gha.LIST_INSTALLATION_SCOPE)


class CreateRepositoryScopeTests(unittest.TestCase):
    """ENC-TSK-U34: the create token carries exactly metadata read and repository_creation write."""

    PERMS = {"metadata": "read", "repository_creation": "write"}

    def setUp(self):
        gha._token_cache.clear()
        self.addCleanup(gha._token_cache.clear)

    def _token(self, returned):
        payload = _mint_payload(permissions=returned)
        payload["repository_selection"] = "all"
        payload.pop("repositories", None)
        with patch.object(gha, "generate_app_jwt", return_value="app-jwt"), \
             patch.object(gha.urllib.request, "urlopen", return_value=_urlopen_response(payload)) as mock_open:
            token = gha.get_installation_token(_config(), scope=gha.CREATE_REPOSITORY_SCOPE)
        return token, json.loads(mock_open.call_args[0][0].data)

    def test_asks_for_exactly_the_two_permissions_and_is_not_kept(self):
        token, body = self._token(self.PERMS)
        self.assertEqual((token, body), (_SECRET_TOKEN, {"permissions": self.PERMS}))
        self.assertEqual(gha._token_cache, {})

    def test_a_wider_or_other_answer_is_discarded(self):
        for returned in ({**self.PERMS, "administration": "write"}, {**self.PERMS, "contents": "read"}, {"metadata": "read"}, {}):
            with self.assertRaises(gha.ScopeNotHonoredError, msg=str(returned)):
                self._token(returned)

    def test_no_scope_that_names_repositories_can_ask_for_it(self):
        self.assertNotIn("repository_creation", gha.APP_PERMISSION_GRID)
        with self.assertRaises(gha.PermissionOutsideGridError):
            gha.normalize_scope({"repositories": ["enceladus"], "permissions": {"repository_creation": "write"}})
        for perms in ({"repository_creation": "write"}, {**self.PERMS, "contents": "write"}, {"metadata": "read", "administration": "write"}):
            with self.assertRaises(gha.InvalidScopeError):
                gha.normalize_scope({"repositories": "all", "permissions": perms})
        with self.assertRaises(gha.InvalidScopeError):
            gha.github_request(_config(), "POST", "/orgs/x/repos", scope=gha.CREATE_REPOSITORY_SCOPE)


class ScopedCacheKeyTests(unittest.TestCase):
    def setUp(self):
        gha._token_cache.clear()

    def tearDown(self):
        gha._token_cache.clear()

    def _entry(self, token):
        now = time.time()
        return {"token": token, "minted_at": now, "expires_at_epoch": now + 3600.0}

    def test_key_is_app_installation_and_normalized_scope(self):
        config = _config()
        scope = gha.normalize_scope(_SCOPE)
        self.assertEqual(
            gha._cache_key(config, scope),
            ("12345", "67890", (("enceladus",), (("contents", "read"),))),
        )
        self.assertEqual(gha._cache_key(config), ("12345", "67890", None))

    def test_differently_written_equal_scopes_share_one_entry(self):
        with patch.object(gha, "_mint_installation_token", return_value=self._entry("t1")) as mock_mint:
            gha.get_installation_token(_config(), {"repositories": ["Enceladus"], "permissions": {"Contents": "Read"}})
            gha.get_installation_token(_config(), {"repositories": ["enceladus"], "permissions": {"contents": "read"}})
        mock_mint.assert_called_once()

    def test_different_scopes_do_not_share_an_entry(self):
        tokens = iter(["unscoped", "read-enc", "write-enc", "read-fin"])
        with patch.object(gha, "_mint_installation_token", side_effect=lambda *a: self._entry(next(tokens))) as mock_mint:
            got = [
                gha.get_installation_token(_config()),
                gha.get_installation_token(_config(), {"repositories": ["enceladus"], "permissions": {"contents": "read"}}),
                gha.get_installation_token(_config(), {"repositories": ["enceladus"], "permissions": {"contents": "write"}}),
                gha.get_installation_token(_config(), {"repositories": ["finance"], "permissions": {"contents": "read"}}),
            ]
        self.assertEqual(got, ["unscoped", "read-enc", "write-enc", "read-fin"])
        self.assertEqual(mock_mint.call_count, 4)
        self.assertEqual(len(gha._token_cache), 4)

    def test_a_scoped_token_is_never_served_to_an_unscoped_call(self):
        with patch.object(gha, "_mint_installation_token", side_effect=[self._entry("scoped"), self._entry("whole")]):
            self.assertEqual(gha.get_installation_token(_config(), _SCOPE), "scoped")
            self.assertEqual(gha.get_installation_token(_config()), "whole")

    def test_unscoped_call_passes_only_the_config_to_the_mint(self):
        # Behaviour with no scope is exactly as before this lane.
        with patch.object(gha, "_mint_installation_token", return_value=self._entry("t")) as mock_mint:
            gha.get_installation_token(_config())
        mock_mint.assert_called_once_with(_config())

    def test_scope_is_positional_second_and_force_refresh_stays_keyword(self):
        with patch.object(gha, "_mint_installation_token", return_value=self._entry("t")) as mock_mint:
            gha.get_installation_token(_config(), _SCOPE)
            gha.get_installation_token(_config(), _SCOPE, force_refresh=True)
        self.assertEqual(mock_mint.call_count, 2)
        with self.assertRaises(TypeError):
            gha.get_installation_token(_config(), _SCOPE, True)  # type: ignore[misc]

    def test_github_request_keeps_its_scope_across_the_remint(self):
        old = {"token": "old", "minted_at": time.time() - 4000, "expires_at_epoch": time.time() + 3600}
        new = self._entry("new")
        with patch.object(gha, "_mint_installation_token", side_effect=[old, new]) as mock_mint, \
             patch.object(gha, "_do_request", side_effect=[(401, {"message": "x"}), (200, {})]):
            status, _ = gha.github_request(_config(), "GET", "/repos/o/enceladus", scope=_SCOPE)
        self.assertEqual(status, 200)
        for call in mock_mint.call_args_list:
            self.assertEqual(call[0][1], gha.normalize_scope(_SCOPE))


# ---------------------------------------------------------------------------
# Call-site guard: every call site added by ENC-PLN-109 must pass a scope.
# ---------------------------------------------------------------------------

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
_AUTH_MODULE = "enceladus_shared.github_app_auth"
#: ENC-TSK-T63-0C: a function whose layer predates the scoped mint (coordination_api, on
#: enceladus-shared:15) gets the same source file vendored to its root by .build_extras and
#: imports it as `github_app_auth`. That import is the shared mint too, so it is scanned too.
_AUTH_MODULES = (_AUTH_MODULE, "github_app_auth")
_AUTH_FILE = os.path.join("backend", "lambda", "shared_layer", "python", "enceladus_shared", "github_app_auth.py")
_SCAN_ROOTS = ("backend/lambda", "tools")
_SKIP_DIRS = {"node_modules", ".git", "worktrees", "__pycache__", ".pnpm-store", "site-packages"}

#: The functions that mint or use a token, and how a scope is passed. For
#: get_installation_token it is the second positional argument or scope=; for
#: github_request it is scope= only.
_SCOPED_FUNCTIONS = {"get_installation_token": 2, "github_request": None}

#: Call sites that existed before ENC-PLN-109 and mint the App's whole grid.
#: This is a ratchet, not a licence: the count is exact. A new unscoped call in
#: any file fails the build; a lane that scopes or removes one of these lowers
#: its number here in the same pull request. ENC-TSK-T63-0C folded the other two
#: copies of the mint (coordination_api, github_integration) into the shared one;
#: both call it with a scope, so neither is in this table.
#: ENC-TSK-T62 (ENC-ISS-934) removed auth_refresh's call with the browser token
#: route, so its entry (1) is gone.
LEGACY_UNSCOPED_CALL_SITES = {
    "backend/lambda/checkout_service/lambda_function.py": 2,
    "backend/lambda/deploy_decide/lambda_function.py": 2,
}


def _unscoped_call_sites(source: str):
    """Return [(function, lineno)] for each call to the shared mint, under any
    import alias, that passes no scope (absent, or the literal None)."""
    tree = ast.parse(source)
    func_aliases = {}
    module_aliases = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.module in _AUTH_MODULES:
                for a in node.names:
                    if a.name in _SCOPED_FUNCTIONS:
                        func_aliases[a.asname or a.name] = a.name
            elif node.module == "enceladus_shared":
                for a in node.names:
                    if a.name == "github_app_auth":
                        module_aliases.add(a.asname or a.name)
        elif isinstance(node, ast.Import):
            for a in node.names:
                if a.name in _AUTH_MODULES:
                    module_aliases.add(a.asname or a.name)
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = None
        if isinstance(node.func, ast.Name) and node.func.id in func_aliases:
            fn = func_aliases[node.func.id]
        elif isinstance(node.func, ast.Attribute) and node.func.attr in _SCOPED_FUNCTIONS:
            owner = ast.unparse(node.func.value)
            if owner in module_aliases:
                fn = node.func.attr
        if fn is None:
            continue
        positional = _SCOPED_FUNCTIONS[fn]
        scope_arg = None
        for kw in node.keywords:
            if kw.arg == "scope":
                scope_arg = kw.value
        if scope_arg is None and positional is not None and len(node.args) >= positional:
            scope_arg = node.args[positional - 1]
        is_none = isinstance(scope_arg, ast.Constant) and scope_arg.value is None
        if scope_arg is None or is_none:
            found.append((fn, node.lineno))
    return found


def _scan_tree():
    counts = {}
    for root in _SCAN_ROOTS:
        for dirpath, dirnames, filenames in os.walk(os.path.join(_REPO_ROOT, root)):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            for name in filenames:
                if not name.endswith(".py") or name.startswith("test_") or name.endswith("_test.py"):
                    continue
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, _REPO_ROOT)
                if rel == _AUTH_FILE or os.sep + "enceladus_shared" + os.sep in rel:
                    continue
                with open(full, encoding="utf-8") as fh:
                    source = fh.read()
                if "github_app_auth" not in source:
                    continue
                try:
                    sites = _unscoped_call_sites(source)
                except SyntaxError:
                    continue
                if sites:
                    counts[rel.replace(os.sep, "/")] = len(sites)
    return counts


class ScopeCallSiteGuardTests(unittest.TestCase):
    """Fails the build when a call site added by ENC-PLN-109 passes no scope."""

    def test_scanner_flags_an_unscoped_call_under_every_import_style(self):
        src = (
            "from enceladus_shared.github_app_auth import get_installation_token as g, github_request as r\n"
            "from enceladus_shared import github_app_auth as gha\n"
            "import enceladus_shared.github_app_auth\n"
            "g(cfg)\n"                                  # 1 unscoped
            "g(cfg, force_refresh=True)\n"              # 2 unscoped
            "g(cfg, None)\n"                            # 3 literal None
            "g(cfg, scope=None)\n"                      # 4 literal None
            "r(cfg, 'GET', '/x')\n"                     # 5 unscoped
            "gha.get_installation_token(cfg)\n"         # 6 unscoped via module alias
            "gha.github_request(cfg, 'GET', '/x')\n"    # 7 unscoped via module alias
            "enceladus_shared.github_app_auth.get_installation_token(cfg)\n"  # 8 dotted module
        )
        self.assertEqual(len(_unscoped_call_sites(src)), 8)

    def test_scanner_covers_the_vendored_root_module_name(self):
        src = (
            "from github_app_auth import get_installation_token as g\n"
            "import github_app_auth as gha\n"
            "g(cfg)\n"                       # 1 unscoped
            "gha.get_installation_token(cfg)\n"  # 2 unscoped
            "g(cfg, scope=scope)\n"          # scoped
        )
        self.assertEqual(len(_unscoped_call_sites(src)), 2)

    def test_scanner_follows_the_try_except_fallback_import(self):
        src = (
            "try:\n"
            "    from github_app_auth import get_installation_token as g\n"
            "except ImportError:\n"
            "    from enceladus_shared.github_app_auth import get_installation_token as g\n"
            "g(cfg)\n"
            "g(cfg, scope=scope)\n"
        )
        self.assertEqual(len(_unscoped_call_sites(src)), 1)

    def test_scanner_passes_a_scoped_call(self):
        src = (
            "from enceladus_shared.github_app_auth import get_installation_token, github_request\n"
            "get_installation_token(cfg, scope)\n"
            "get_installation_token(cfg, scope=scope)\n"
            "github_request(cfg, 'GET', '/x', scope=scope)\n"
        )
        self.assertEqual(_unscoped_call_sites(src), [])

    def test_scanner_ignores_unrelated_functions_with_the_same_name(self):
        src = "def get_installation_token(c): ...\nget_installation_token(1)\n"
        self.assertEqual(_unscoped_call_sites(src), [])

    def test_no_call_site_beyond_the_legacy_allowance_passes_no_scope(self):
        found = _scan_tree()
        extra = {
            path: n for path, n in found.items() if n > LEGACY_UNSCOPED_CALL_SITES.get(path, 0)
        }
        self.assertEqual(
            extra,
            {},
            "A call to enceladus_shared.github_app_auth.get_installation_token / github_request "
            "passes no scope. Every call site added by ENC-PLN-109 must pass a scope "
            "(repository names + permission map). See BRD DOC-DAA271DB76AF section 5.1.",
        )

    def test_the_legacy_allowance_is_exact(self):
        found = _scan_tree()
        self.assertEqual(
            found,
            LEGACY_UNSCOPED_CALL_SITES,
            "LEGACY_UNSCOPED_CALL_SITES no longer matches the tree. A lane that scoped or "
            "removed a pre-plan call lowers its count here in the same pull request.",
        )


# ---------------------------------------------------------------------------
# One mint: nothing but the shared module posts to the access-token endpoint
# (ENC-TSK-T63-0C, BRD DOC-DAA271DB76AF 5.1 / D-09; second half of T-16).
# ---------------------------------------------------------------------------

_MINT_ENDPOINT_MARKERS = ("access_tokens", "app/installations")
_CODE_SUFFIXES = (".py", ".sh", ".bash", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".yml", ".yaml")
#: Where code that could post to GitHub lives. Docs, fixtures and the dictionary may name the
#: endpoint in prose; code may not.
_MINT_SCAN_ROOTS = ("backend", "tools", "infrastructure", ".github", "frontend", "scripts")


def _iter_code_files():
    for root in _MINT_SCAN_ROOTS:
        base = os.path.join(_REPO_ROOT, root)
        if not os.path.isdir(base):
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and d != "dist"]
            for name in filenames:
                if name.endswith(_CODE_SUFFIXES):
                    yield os.path.join(dirpath, name)


def _is_test_file(path: str) -> bool:
    name = os.path.basename(path)
    return name.startswith("test_") or name.endswith(("_test.py", ".test.ts", ".test.tsx", ".spec.ts"))


# ---------------------------------------------------------------------------
# ENC-TSK-T98: the all-repositories listing scope has exactly one call site.
# ---------------------------------------------------------------------------

#: file -> number of references. A second use anywhere fails the build; moving the one call
#: site means changing this table in the same pull request, with a reason.
LISTING_SCOPE_CALL_SITES = {"backend/lambda/github_integration/lambda_function.py": 1}
_LISTING_NAMES = {"LIST_INSTALLATION_SCOPE", "ALL_REPOSITORIES"}


def _listing_scope_references(source: str) -> int:
    """Count uses of the listing scope in a module: its constants, or a literal scope dict whose
    repositories value is the string "all"."""
    tree = ast.parse(source)
    n = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in _LISTING_NAMES and isinstance(node.ctx, ast.Load):
            n += 1
        elif isinstance(node, ast.Attribute) and node.attr in _LISTING_NAMES:
            n += 1
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if (
                    isinstance(k, ast.Constant) and k.value == "repositories"
                    and isinstance(v, ast.Constant) and v.value == "all"
                ):
                    n += 1
    return n


class ListingScopeCallSiteTests(unittest.TestCase):
    def test_scanner_counts_each_way_to_name_the_listing_scope(self):
        src = (
            "from enceladus_shared.github_app_auth import LIST_INSTALLATION_SCOPE as L, get_installation_token\n"
            "import enceladus_shared.github_app_auth as gha\n"
            "get_installation_token(cfg, scope=LIST_INSTALLATION_SCOPE)\n"       # 1
            "get_installation_token(cfg, scope=gha.LIST_INSTALLATION_SCOPE)\n"   # 2
            "get_installation_token(cfg, scope={'repositories': 'all', 'permissions': {'metadata': 'read'}})\n"  # 3
            "x = gha.ALL_REPOSITORIES\n"                                          # 4
        )
        self.assertGreaterEqual(_listing_scope_references(src), 4)
        self.assertEqual(_listing_scope_references("get_installation_token(cfg, scope={'repositories': ['enceladus']})"), 0)

    def test_the_listing_scope_has_exactly_the_one_named_call_site(self):
        found = {}
        for root in _SCAN_ROOTS:
            for dirpath, dirnames, filenames in os.walk(os.path.join(_REPO_ROOT, root)):
                dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
                for name in filenames:
                    if not name.endswith(".py") or name.startswith("test_") or name.endswith("_test.py"):
                        continue
                    full = os.path.join(dirpath, name)
                    rel = os.path.relpath(full, _REPO_ROOT).replace(os.sep, "/")
                    if rel == _AUTH_FILE.replace(os.sep, "/"):
                        continue
                    with open(full, encoding="utf-8") as fh:
                        source = fh.read()
                    if "repositories" not in source and "LIST_INSTALLATION_SCOPE" not in source and "ALL_REPOSITORIES" not in source:
                        continue
                    try:
                        n = _listing_scope_references(source)
                    except SyntaxError:
                        continue
                    if n:
                        found[rel] = n
        self.assertEqual(
            found,
            LISTING_SCOPE_CALL_SITES,
            "The all-repositories listing scope (metadata read on every repository) has ONE call site: "
            "github_integration's installation repo list (ENC-TSK-T98). A second use needs a ruling.",
        )


class CreateScopeCallSiteTests(unittest.TestCase):
    def test_the_create_scope_is_used_once_by_the_apply_of_an_approved_card(self):
        found = {}
        for full in _iter_code_files():
            rel = os.path.relpath(full, _REPO_ROOT).replace(os.sep, "/")
            if not rel.endswith(".py") or rel == _AUTH_FILE.replace(os.sep, "/") or _is_test_file(full):
                continue
            with open(full, encoding="utf-8") as fh:
                text = fh.read()
            if "CREATE_REPOSITORY_SCOPE" not in text and "repository_creation" not in text:
                continue
            found[rel] = (text.count("scope=_CREATE_REPOSITORY_SCOPE"), text.count("repository_creation"))
        self.assertEqual(found, {"backend/lambda/coordination_api/lambda_function.py": (1, 0)},
                         "The create token has ONE call site (ENC-TSK-U34). A second use needs io's ruling.")


class SingleMintTests(unittest.TestCase):
    """CI holds that no function other than the shared mint posts to the installation
    access-token endpoint, and that no second copy of the mint module exists."""

    def test_only_the_shared_module_names_the_access_token_endpoint(self):
        offenders = []
        for full in _iter_code_files():
            rel = os.path.relpath(full, _REPO_ROOT).replace(os.sep, "/")
            if rel == _AUTH_FILE.replace(os.sep, "/") or _is_test_file(full):
                continue
            try:
                with open(full, encoding="utf-8") as fh:
                    text = fh.read()
            except (UnicodeDecodeError, OSError):
                continue
            hits = [m for m in _MINT_ENDPOINT_MARKERS if m in text]
            if hits:
                offenders.append(f"{rel}: {', '.join(hits)}")
        self.assertEqual(
            offenders,
            [],
            "Only enceladus_shared/github_app_auth.py may name the installation access-token "
            "endpoint. Call get_installation_token(config, scope=...) instead of minting your own "
            "(BRD DOC-DAA271DB76AF 5.1, D-09).",
        )

    def test_there_is_one_copy_of_the_mint_module_in_the_tree(self):
        copies = []
        for root in ("backend", "tools"):
            for dirpath, dirnames, filenames in os.walk(os.path.join(_REPO_ROOT, root)):
                dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
                if "github_app_auth.py" in filenames:
                    copies.append(
                        os.path.relpath(os.path.join(dirpath, "github_app_auth.py"), _REPO_ROOT).replace(os.sep, "/")
                    )
        self.assertEqual(copies, [_AUTH_FILE.replace(os.sep, "/")])

    def test_build_extras_vendor_the_mint_only_from_its_one_source(self):
        """A function that cannot import the layer may carry the mint in its build, but only by
        copying the shared file: a .build_extras line that ends in github_app_auth.py must name it."""
        source = _AUTH_FILE.replace(os.sep, "/")
        bad = []
        for dirpath, dirnames, filenames in os.walk(os.path.join(_REPO_ROOT, "backend", "lambda")):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            if ".build_extras" not in filenames:
                continue
            with open(os.path.join(dirpath, ".build_extras"), encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    src = line.split(" => ", 1)[0].strip()
                    dest = line.split(" => ", 1)[1].strip() if " => " in line else os.path.basename(src)
                    if os.path.basename(dest) == "github_app_auth.py" and src != source:
                        bad.append(f"{os.path.relpath(dirpath, _REPO_ROOT)}: {line}")
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
