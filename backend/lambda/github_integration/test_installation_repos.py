"""test_installation_repos.py -- ENC-TSK-T98: the installation repo list.

No network, no credential. The token is "fake-token"; tests check it never reaches a response or a log.
"""

from __future__ import annotations

import io
import json
import logging
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))

import installation_repos as ir  # noqa: E402

TOKEN = "fake-token"
INTERNAL = {"auth_mode": "internal-key"}


def _page(names, total):
    return json.dumps({
        "total_count": total,
        "repositories": [
            {"full_name": n, "private": True, "description": "secret words", "html_url": "https://x", "owner": {"login": "o"}}
            for n in names
        ],
    }).encode()


class Body(io.BytesIO):
    pass


class PagedTransport:
    """pages: list of (status, bytes). Records each request."""

    def __init__(self, pages):
        self.pages = list(pages)
        self.calls = []

    def request(self, url, headers, timeout):
        self.calls.append((url, dict(headers)))
        status, data = self.pages[len(self.calls) - 1]
        return status, {}, Body(data)


def _names(n, start=0):
    return [f"NX-2021-L/repo-{i:03d}" for i in range(start, start + n)]


class RouteTests(unittest.TestCase):
    def _call(self, claims, transport, cache=None, now=None):
        """The wiring in lambda_function: one function mints, walks and returns names."""
        mints = []

        def list_repos():
            mints.append(1)
            token = TOKEN  # minted here, used here, gone when this returns
            return ir.list_installation_repos("https://api.github.com", transport, token)

        return (
            *ir.handle(
                claims,
                list_repos=list_repos,
                cache=cache if cache is not None else {"at": 0.0, "repos": None},
                now=now or (lambda: 1000.0),
            ),
            mints,
        )

    def test_other_callers_are_refused_before_any_mint_or_call(self):
        for claims in (None, {}, {"sub": "x"}, {"auth_mode": "cognito"}):
            t = PagedTransport([])
            status, body, mints = self._call(claims, t)
            self.assertEqual(status, 403, claims)
            self.assertEqual(body["error"]["code"], "PERMISSION_DENIED")
            self.assertEqual((mints, t.calls), ([], []))

    def test_every_page_is_read_and_only_names_and_a_count_come_back(self):
        a, b, c = _names(100), _names(100, 100), _names(7, 200)
        t = PagedTransport([(200, _page(a, 207)), (200, _page(b, 207)), (200, _page(c, 207))])
        status, body, mints = self._call(INTERNAL, t)
        self.assertEqual(status, 200)
        self.assertEqual(body["count"], 207)
        self.assertEqual(sorted(body), ["count", "repos", "success"])
        self.assertEqual(body["repos"], sorted(a + b + c, key=str.lower))
        self.assertEqual(len(t.calls), 3)
        self.assertEqual(mints, [1])
        self.assertIn("page=1", t.calls[0][0])
        self.assertIn("page=3", t.calls[2][0])
        text = json.dumps(body)
        for leak in ("secret words", "https://x", "private", TOKEN):
            self.assertNotIn(leak, text)
        # the token is sent to GitHub only, as a bearer
        self.assertEqual(t.calls[0][1]["Authorization"], f"Bearer {TOKEN}")

    def test_an_exact_multiple_of_the_page_size_reads_the_empty_last_page(self):
        t = PagedTransport([(200, _page(_names(100), 100)), (200, _page([], 100))])
        status, body, _ = self._call(INTERNAL, t)
        self.assertEqual((status, body["count"], len(t.calls)), (200, 100, 2))

    def test_a_failed_page_fails_the_whole_call_with_upstream_github(self):
        t = PagedTransport([(200, _page(_names(100), 150)), (500, b"{}")])
        status, body, _ = self._call(INTERNAL, t)
        self.assertEqual((status, body["error"]["code"]), (502, "UPSTREAM_GITHUB"))
        self.assertNotIn("repos", body)
        self.assertEqual(body["error"]["upstream_status"], 500)

    def test_a_github_403_is_reported_as_a_status_not_an_auth_defect(self):
        status, body, _ = self._call(INTERNAL, PagedTransport([(403, b"{}")]))
        self.assertEqual((status, body["error"]["code"], body["error"]["upstream_status"]), (502, "UPSTREAM_GITHUB", 403))

    def test_a_count_that_does_not_match_githubs_total_fails(self):
        t = PagedTransport([(200, _page(_names(5), 6))])
        status, body, _ = self._call(INTERNAL, t)
        self.assertEqual((status, body["error"]["code"]), (502, "UPSTREAM_GITHUB"))

    def test_a_page_that_is_not_json_or_has_a_bad_name_fails(self):
        for data in (b"<html>", json.dumps({"repositories": [{"full_name": "no-slash"}]}).encode(), json.dumps({"repositories": "x"}).encode()):
            status, body, _ = self._call(INTERNAL, PagedTransport([(200, data)]))
            self.assertEqual((status, body["error"]["code"]), (502, "UPSTREAM_GITHUB"), data[:20])

    def test_a_walk_past_the_page_cap_fails_instead_of_truncating(self):
        pages = [(200, _page(_names(100, i * 100), 99999)) for i in range(ir.MAX_PAGES)]
        status, body, _ = self._call(INTERNAL, PagedTransport(pages))
        self.assertEqual((status, body["error"]["code"]), (502, "UPSTREAM_GITHUB"))

    def test_a_mint_failure_is_a_502_and_not_cached(self):
        cache = {"at": 0.0, "repos": None}

        def bad_list():
            raise ValueError("scope refused")

        status, body = ir.handle(INTERNAL, list_repos=bad_list, cache=cache)
        self.assertEqual((status, body["error"]["code"]), (502, "UPSTREAM_GITHUB"))
        self.assertIsNone(cache["repos"])

    def test_the_good_answer_is_cached_for_a_few_minutes_and_a_failure_is_not(self):
        cache = {"at": 0.0, "repos": None}
        t = PagedTransport([(200, _page(_names(3), 3))])
        s1, b1, m1 = self._call(INTERNAL, t, cache=cache, now=lambda: 1000.0)
        s2, b2, m2 = self._call(INTERNAL, PagedTransport([]), cache=cache, now=lambda: 1000.0 + ir.CACHE_TTL_SECONDS - 1)
        self.assertEqual((s1, s2, b1, m2), (200, 200, b2, []))
        # expired: a fresh walk; this one fails and does not replace the old cache entry's use
        s3, b3, _ = self._call(INTERNAL, PagedTransport([(500, b"{}")]), cache=cache, now=lambda: 1000.0 + ir.CACHE_TTL_SECONDS + 1)
        self.assertEqual(s3, 502)

    def test_the_token_never_reaches_the_log(self):
        with self.assertLogs(ir.logger, level=logging.INFO) as logs:
            self._call(INTERNAL, PagedTransport([(200, _page(_names(2), 2))]))
        self.assertNotIn(TOKEN, "\n".join(logs.output))
        with self.assertLogs(ir.logger, level=logging.ERROR) as logs:
            ir.handle(INTERNAL, list_repos=lambda: (_ for _ in ()).throw(RuntimeError("failed")), cache={"at": 0.0, "repos": None})
        self.assertNotIn(TOKEN, "\n".join(logs.output))


class WiringTests(unittest.TestCase):
    """lambda_function's one call site, with the real shared mint and GitHub faked."""

    def _gi(self):
        import importlib.util

        os.environ.setdefault("GITHUB_APP_ID", "12345")
        os.environ.setdefault("GITHUB_INSTALLATION_ID", "67890")
        spec = importlib.util.spec_from_file_location("gi_installation_repos_wiring", os.path.join(HERE, "lambda_function.py"))
        gi = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gi)
        return gi

    def test_the_route_mints_the_listing_scope_once_per_walk_and_returns_only_names(self):
        from unittest.mock import patch

        from enceladus_shared import github_app_auth as gha

        gi = self._gi()
        gha._token_cache.clear()
        mint_payload = {
            "token": TOKEN, "expires_at": "2030-01-01T00:00:00Z",
            "permissions": {"metadata": "read"}, "repository_selection": "all",
        }

        class Resp:
            def __init__(self, data):
                self._d = data

            def read(self):
                return self._d

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        posted = []

        def fake_urlopen(req, timeout=0):
            posted.append((req.get_method(), req.full_url, req.data))
            return Resp(json.dumps(mint_payload).encode())

        transport = PagedTransport([(200, _page(_names(3), 3))])
        event = {
            "requestContext": {"http": {"method": "GET", "path": "/api/v1/github/code/installation-repos"}},
            "headers": {"x-coordination-internal-key": "k"},
        }
        ir._CACHE.update({"at": 0.0, "repos": None})
        with patch.object(gi, "COORDINATION_INTERNAL_API_KEYS", ("k",)), \
             patch.object(gha, "generate_app_jwt", return_value="app-jwt"), \
             patch.object(gha.urllib.request, "urlopen", side_effect=fake_urlopen), \
             patch.object(gi.code_snapshot, "UrllibTransport", lambda: transport):
            resp = gi.lambda_handler(event, None)
        self.assertEqual(resp["statusCode"], 200)
        body = json.loads(resp["body"])
        self.assertEqual(body["count"], 3)
        self.assertEqual(sorted(body), ["count", "repos", "success"])
        self.assertNotIn(TOKEN, resp["body"])
        # the mint request carried no repositories key and asked for exactly metadata read
        self.assertEqual(len(posted), 1)
        self.assertEqual(json.loads(posted[0][2]), {"permissions": {"metadata": "read"}})
        self.assertEqual(gha._token_cache, {})  # the listing token was never kept
        ir._CACHE.update({"at": 0.0, "repos": None})

    def test_another_caller_is_refused_by_the_route_before_any_mint(self):
        from unittest.mock import patch

        from enceladus_shared import github_app_auth as gha

        gi = self._gi()
        event = {
            "requestContext": {"http": {"method": "GET", "path": "/api/v1/github/code/installation-repos"}},
            "headers": {},
        }
        with patch.object(gha, "generate_app_jwt") as jwt_mock:
            resp = gi.lambda_handler(event, None)
        self.assertEqual(resp["statusCode"], 401)
        jwt_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
