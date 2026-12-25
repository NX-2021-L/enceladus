"""ENC-TSK-U99: sign-in tokens are verified against the user pool's keys before a request is served."""
from __future__ import annotations

import json
import os
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import lambda_function as lf  # noqa: E402

try:  # the verifier needs PyJWT and cryptography (the shared layer carries them)
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa
    from enceladus_shared import auth as shared_auth
    HAVE = True
except Exception:  # noqa: BLE001
    HAVE = False
    if os.environ.get("CI"):  # in CI a missing library is a failure, never a skip
        raise

POOL, CLIENT = "us-west-2_testpool", "client-web-app"
ISS = "https://cognito-idp.us-west-2.amazonaws.com/" + POOL


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@unittest.skipUnless(HAVE, "PyJWT / cryptography / enceladus_shared not importable here")
class VerifiedAuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.good, cls.other = _key(), _key()

    def setUp(self):
        self.patches = [
            patch.object(shared_auth, "COGNITO_USER_POOL_ID", POOL),
            patch.object(shared_auth, "COGNITO_CLIENT_ID", CLIENT),
            patch.object(shared_auth, "_get_jwks", lambda: {"kid1": self.good.public_key()}),
            patch.object(lf, "COORDINATION_INTERNAL_API_KEY", "svc-key"),
            patch.object(lf, "COORDINATION_INTERNAL_API_KEY_PREVIOUS", ""),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def tok(self, key=None, kid="kid1", alg="RS256", **claims):
        base = {"sub": "u", "iss": ISS, "aud": CLIENT, "exp": int(time.time()) + 600, "token_use": "id", "cognito:username": "io"}
        base.update(claims)
        base = {k: v for k, v in base.items() if v is not None}
        return jwt.encode(base, key or self.good, algorithm=alg, headers={"kid": kid})

    @staticmethod
    def cookie(t):
        return {"headers": {"cookie": "enceladus_id_token=" + t}}

    @staticmethod
    def header(t):
        return {"headers": {"authorization": "Bearer " + t}}

    def assert_refused_both_ways(self, t, why):
        for event in (self.cookie(t), self.header(t)):
            self.assertEqual(lf._authenticate(event), "Authentication required", why)

    # ---- accepted: what the signed-in web app and the other callers really send ----
    def test_the_web_apps_id_token_cookie_is_accepted_in_both_cookie_forms(self):
        t = self.tok()
        self.assertIsNone(lf._authenticate(self.cookie(t)))
        self.assertIsNone(lf._authenticate({"headers": {}, "cookies": ["enceladus_id_token=" + t]}))

    def test_a_bearer_id_token_and_an_access_token_of_this_app_client_are_accepted(self):
        self.assertIsNone(lf._authenticate({"headers": {"authorization": "Bearer " + self.tok()}}))
        access = self.tok(aud=None, token_use="access", client_id=CLIENT)
        self.assertIsNone(lf._authenticate({"headers": {"Authorization": "Bearer " + access}}))

    def test_the_internal_key_still_works_without_any_token(self):
        self.assertIsNone(lf._authenticate({"headers": {"x-coordination-internal-key": "svc-key"}}))
        self.assertEqual(lf._authenticate({"headers": {"x-coordination-internal-key": "wrong"}}), "Authentication required")

    # ---- refused ----
    def test_a_token_that_is_only_a_string_is_refused(self):
        for event in (self.cookie("abc123"), {"headers": {"authorization": "Bearer abc123"}}, {"headers": {"authorization": "Bearer "}},
                      {"headers": {}, "cookies": ["enceladus_id_token="]}, {"headers": {}}):
            self.assertEqual(lf._authenticate(event), "Authentication required")

    def test_a_token_signed_by_another_key_is_refused_even_with_a_known_kid(self):
        self.assert_refused_both_ways(self.tok(key=self.other), "id token")
        self.assert_refused_both_ways(self.tok(key=self.other, aud=None, token_use="access", client_id=CLIENT), "access token")

    def test_expired_wrong_audience_wrong_client_and_unknown_kid_are_refused(self):
        refused = [self.tok(exp=int(time.time()) - 5), self.tok(aud="some-other-client"),
                   self.tok(aud=None, token_use="access", client_id="some-other-client"),
                   self.tok(aud=None, token_use="id"),                                   # no audience, not an access token
                   self.tok(kid="unknown-kid")]
        for t in refused:
            self.assert_refused_both_ways(t, t[:20])

    def test_a_token_without_this_pools_issuer_is_refused_in_both_kinds(self):
        for iss in (None, "https://cognito-idp.us-west-2.amazonaws.com/us-west-2_otherpool",
                    "https://cognito-idp.us-east-1.amazonaws.com/" + POOL, ISS + "/", POOL):
            self.assert_refused_both_ways(self.tok(iss=iss), "id token, iss=%r" % iss)
            self.assert_refused_both_ways(self.tok(iss=iss, aud=None, token_use="access", client_id=CLIENT), "access token, iss=%r" % iss)

    def test_an_unsigned_or_symmetric_token_is_refused(self):
        header = {"alg": "none", "kid": "kid1"}
        import base64
        b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
        unsigned = b(header) + "." + b({"sub": "u", "iss": ISS, "aud": CLIENT, "exp": int(time.time()) + 600}) + "."
        self.assertEqual(lf._authenticate(self.cookie(unsigned)), "Authentication required")
        hs = jwt.encode({"sub": "u", "iss": ISS, "aud": CLIENT, "exp": int(time.time()) + 600}, "x" * 40, algorithm="HS256", headers={"kid": "kid1"})
        self.assertEqual(lf._authenticate(self.cookie(hs)), "Authentication required")

    def test_when_the_key_set_cannot_be_fetched_every_token_is_refused(self):
        t = self.tok()
        for boom in (OSError("network unreachable"), TimeoutError("jwks"), ValueError("COGNITO_USER_POOL_ID not set"), RuntimeError("x")):
            with patch.object(shared_auth, "_get_jwks", side_effect=boom):
                self.assertEqual(lf._authenticate(self.cookie(t)), "Authentication required", repr(boom))
                self.assertEqual(lf._authenticate({"headers": {"authorization": "Bearer " + t}}), "Authentication required")

    def test_when_the_pool_settings_are_missing_every_token_is_refused(self):
        t = self.tok()
        for name in ("COGNITO_USER_POOL_ID", "COGNITO_CLIENT_ID"):
            with patch.object(shared_auth, name, ""):
                self.assertEqual(lf._authenticate(self.cookie(t)), "Authentication required", name)

    def test_the_signature_is_checked_on_the_public_route_path_end_to_end(self):
        event = {"headers": {"cookie": "enceladus_id_token=" + self.tok(key=self.other)}, "rawPath": "/api/v1/tracker/graphsearch",
                 "requestContext": {"http": {"method": "GET", "path": "/api/v1/tracker/graphsearch"}}, "queryStringParameters": {"query": "x"}}
        out = lf.lambda_handler(event, None)
        self.assertEqual(out["statusCode"], 401)

    def test_a_token_without_an_expiry_is_refused_in_both_kinds(self):
        no_exp_id = jwt.encode({"sub": "u", "iss": ISS, "aud": CLIENT, "token_use": "id"}, self.good, algorithm="RS256", headers={"kid": "kid1"})
        no_exp_access = jwt.encode({"sub": "u", "iss": ISS, "token_use": "access", "client_id": CLIENT}, self.good, algorithm="RS256", headers={"kid": "kid1"})
        for t in (no_exp_id, no_exp_access):
            self.assertEqual(lf._authenticate(self.cookie(t)), "Authentication required")
            self.assertEqual(lf._authenticate({"headers": {"authorization": "Bearer " + t}}), "Authentication required")

    def test_the_embedding_gate_reads_the_cookie_from_the_cookies_array_too(self):
        admin = self.tok(**{"enc:agent_tier": "admin"})
        self.assertIsNone(lf._authorize_embedding_egress({"headers": {}, "cookies": ["enceladus_id_token=" + admin]}))
        other = self.tok(key=self.other, **{"enc:agent_tier": "admin"})
        self.assertIsNotNone(lf._authorize_embedding_egress({"headers": {}, "cookies": ["enceladus_id_token=" + other]}))

    # ---- the raw-embedding gate reads only verified claims ----
    def test_the_admin_claim_counts_only_in_a_verified_token(self):
        other_key = self.tok(key=self.other, **{"enc:agent_tier": "admin"})
        real = self.tok(**{"enc:agent_tier": "admin"})
        plain = self.tok(**{"enc:agent_tier": "standard"})
        self.assertIsNotNone(lf._authorize_embedding_egress({"headers": {"authorization": "Bearer " + other_key}}))
        self.assertIsNotNone(lf._authorize_embedding_egress({"headers": {"authorization": "Bearer " + plain}}))
        self.assertIsNone(lf._authorize_embedding_egress({"headers": {"authorization": "Bearer " + real}}))
        group = self.tok(**{"cognito:groups": ["io-dev-admin"]})
        self.assertIsNone(lf._authorize_embedding_egress({"headers": {"authorization": "Bearer " + group}}))
        self.assertIsNotNone(lf._authorize_embedding_egress({"headers": {"authorization": "Bearer " + self.tok(key=self.other, **{"cognito:groups": ["io-dev-admin"]})}}))
        self.assertIsNone(lf._authorize_embedding_egress({"headers": {"x-coordination-internal-key": "svc-key"}}))


if __name__ == "__main__":
    unittest.main()
