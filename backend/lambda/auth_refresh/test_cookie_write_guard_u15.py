"""ENC-TSK-U15 / ENC-ISS-963: the legacy refresh refuses cross-site forged requests; cookies are Lax."""
import json
import os

import pytest

from test_kit_edge_contract import ORIGIN, RT, _event, _jwt, lf

HERE = os.path.dirname(os.path.abspath(__file__))


@pytest.fixture
def refresh(monkeypatch):
    calls = []
    monkeypatch.setattr(lf, "_refresh_tokens",
                        lambda rt: calls.append(rt) or {"id_token": _jwt({"sub": "u"}), "refresh_token": "r2"})
    return calls


@pytest.mark.parametrize("headers,status,reason", [
    ({"content-type": "text/plain"}, 415, "content_type_required"),
    ({"content-type": "application/x-www-form-urlencoded"}, 415, "content_type_required"),
    ({}, 415, "content_type_required"),
    ({"content-type": "application/json", "origin": "https://evil.example"}, 403, "origin_not_allowed"),
    ({"content-type": "application/json", "origin": "null"}, 403, "origin_not_allowed"),
    ({"content-type": "application/json", "sec-fetch-site": "cross-site"}, 403, "origin_not_allowed"),
])
def test_forged_legacy_refresh_is_refused(refresh, headers, status, reason):
    r = lf.lambda_handler(_event(headers=headers, cookies=RT), None)
    assert (r["statusCode"], json.loads(r["body"])["reason"]) == (status, reason)
    assert not refresh and "cookies" not in r


@pytest.mark.parametrize("headers", [
    {"content-type": "application/json", "origin": ORIGIN},
    {"content-type": "application/json"},
    {"content-type": "application/json", "sec-fetch-site": "same-origin"},
])
def test_legacy_caller_passes_and_gets_lax_cookies(refresh, headers):
    r = lf.lambda_handler(_event(headers=headers, cookies=RT), None)
    assert r["statusCode"] == 200 and refresh == ["rt-1"]
    assert r["cookies"] and all("SameSite=Lax" in c for c in r["cookies"])


def test_callback_cookies_are_lax(monkeypatch):
    monkeypatch.setattr(lf, "_exchange_code_for_tokens",
                        lambda code: {"id_token": _jwt({}), "refresh_token": "r"})
    event = _event(method="GET", path="/api/v1/auth/callback")
    event["queryStringParameters"] = {"code": "c"}
    cookies = lf.lambda_handler(event, None)["cookies"]
    assert len(cookies) == 3 and all("SameSite=Lax" in c for c in cookies)


def test_every_importer_outside_coordination_api_vendors_the_one_source():
    root = os.path.join(HERE, "..", "..", "..")
    for fn in ("auth_refresh", "deploy_decide", "deploy_intake"):
        with open(os.path.join(HERE, "..", fn, ".build_extras"), encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        assert "backend/lambda/coordination_api/cookie_write_guard.py" in lines, fn
    assert os.path.isfile(os.path.join(root, "backend/lambda/coordination_api/cookie_write_guard.py"))
