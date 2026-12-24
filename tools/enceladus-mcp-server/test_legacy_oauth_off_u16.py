"""ENC-TSK-U16 (ENC-ISS-971): the pre-Cognito sign-in routes are off unless enabled.

Offline: each case loads server.py with its own environment and mocks the handlers it dispatches to.
"""
import importlib.util
import json
import os
import pathlib
import sys
import uuid
from unittest.mock import patch

import pytest

MODULE_PATH = pathlib.Path(__file__).with_name("server.py")

COGNITO_OFF = {
    "ENCELADUS_COGNITO_USER_POOL_ID": "",
    "ENCELADUS_COGNITO_CLIENT_ID": "",
    "ENCELADUS_COGNITO_DOMAIN": "",
}
COGNITO_ON = {
    "ENCELADUS_COGNITO_USER_POOL_ID": "us-east-1_TestPool",
    "ENCELADUS_COGNITO_CLIENT_ID": "test-client-id",
    "ENCELADUS_COGNITO_DOMAIN": "https://auth.example.test",
}

ROUTES = [  # (method, path, older handler, Cognito handler)
    ("GET", "/.well-known/oauth-authorization-server", "_handle_oauth_server_metadata", "_handle_cognito_oauth_server_metadata"),
    ("GET", "/.well-known/oauth-authorization-server/mcp", "_handle_oauth_server_metadata", "_handle_cognito_oauth_server_metadata"),
    ("GET", "/authorize", "_handle_oauth_authorize", "_handle_cognito_authorize"),
    ("POST", "/oauth/token", "_handle_oauth_token", "_handle_cognito_token"),
    ("POST", "/oauth/register", "_handle_oauth_register", "_handle_cognito_register"),
]
OLDER_HANDLERS = sorted({r[2] for r in ROUTES})
PRM_PATHS = ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"]
BODIES = ["grant_type=client_credentials&client_id=cid&client_secret=csecret",
          "grant_type=refresh_token&client_id=cid&refresh_token=r",
          "grant_type=authorization_code&client_id=cid&code=c&code_verifier=v", ""]


def _load(cognito, setting=None):
    env = {
        "ENCELADUS_MCP_INTERFACE_MODE": "code",
        "ENCELADUS_MCP_TRANSPORT": "streamable_http",
        "ENCELADUS_MCP_API_KEY": "test-static-key",
        "ENCELADUS_OAUTH_CLIENT_ID": "cid",
        "ENCELADUS_OAUTH_CLIENT_SECRET": "csecret",
        "CUSTOM_DOMAIN": "",
        **(COGNITO_ON if cognito else COGNITO_OFF),
    }
    with patch.dict(os.environ, env, clear=False):
        os.environ.pop("ENCELADUS_LEGACY_OAUTH_ENABLED", None)
        if setting is not None:
            os.environ["ENCELADUS_LEGACY_OAUTH_ENABLED"] = setting
        name = f"enceladus_server_u16_{uuid.uuid4().hex}"
        spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module


def _event(method, path, body=""):
    return {
        "queryStringParameters": {"response_type": "code", "client_id": "cid",
                                  "redirect_uri": "https://client.example.test/cb", "state": "s"},
        "body": body,
        "isBase64Encoded": False,
        "headers": {"host": "mcp.example.test", "x-forwarded-proto": "https"},
        "requestContext": {"http": {"method": method, "path": path}},
    }


def _assert_refused(response):
    assert response["statusCode"] == 404
    assert response["headers"] == {"content-type": "application/json", "cache-control": "no-store"}
    assert json.loads(response["body"]) == {"error": "not_found"}


@pytest.fixture(scope="module")
def off():
    return _load(cognito=False)


@pytest.mark.parametrize("body", BODIES)
@pytest.mark.parametrize("method,path,older,_cognito", ROUTES)
def test_off_routes_answer_404_without_calling_older_handlers(off, method, path, older, _cognito, body, monkeypatch):
    for name in OLDER_HANDLERS:
        monkeypatch.setattr(off, name, lambda event, n=name: pytest.fail(f"{n} was called"))
    _assert_refused(off._handle_oauth_route(_event(method, path, body)))


def test_off_refusal_logs_one_warning_without_values(off, caplog):
    with caplog.at_level("WARNING"):
        off._handle_oauth_route(_event("POST", "/oauth/token", BODIES[0]))
    lines = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert len(lines) == 1
    assert not any(v in lines[0] for v in ("cid", "csecret", "test-static-key"))


@pytest.mark.parametrize("body", BODIES)
@pytest.mark.parametrize("name", OLDER_HANDLERS)
def test_off_handlers_refuse_when_called_directly(off, name, body):
    _assert_refused(getattr(off, name)(_event("POST", "/oauth/token", body)))


@pytest.mark.parametrize("setting", ["0", "false", "yes", "on", ""])
def test_other_values_leave_it_off(setting):
    assert _load(cognito=False, setting=setting).LEGACY_OAUTH_ENABLED is False


@pytest.mark.parametrize("setting", ["1", "true", "TRUE"])
def test_setting_on_dispatches_to_older_handlers(setting, monkeypatch):
    mod = _load(cognito=False, setting=setting)
    for name in OLDER_HANDLERS:
        monkeypatch.setattr(mod, name, lambda event, n=name: {"reached": n})
    for method, path, older, _ in ROUTES:
        assert mod._handle_oauth_route(_event(method, path)) == {"reached": older}


@pytest.mark.parametrize("setting", [None, "1"])
def test_cognito_on_dispatches_to_cognito_handlers(setting, monkeypatch):
    mod = _load(cognito=True, setting=setting)
    for _, _, older, cognito in ROUTES:
        monkeypatch.setattr(mod, older, lambda event: pytest.fail("older handler was called"))
        monkeypatch.setattr(mod, cognito, lambda event, n=cognito: {"reached": n})
    for method, path, _, cognito in ROUTES:
        assert mod._handle_oauth_route(_event(method, path)) == {"reached": cognito}


@pytest.mark.parametrize("cognito,setting,advertised", [
    (False, None, False), (False, "1", True), (True, None, True), (True, "1", True),
])
def test_protected_resource_document(cognito, setting, advertised):
    mod = _load(cognito=cognito, setting=setting)
    for path in PRM_PATHS:
        response = mod._handle_oauth_route(_event("GET", path))
        assert response["statusCode"] == 200
        expected = {"resource": "https://mcp.example.test", "scopes_supported": ["openid", "email", "profile"],
                    "bearer_methods_supported": ["header"]}
        if advertised:
            expected["authorization_servers"] = ["https://mcp.example.test"]
        assert json.loads(response["body"]) == expected


@pytest.mark.parametrize("method,path", [("POST", "/mcp"), ("GET", "/"), ("GET", "/oauth/token"),
                                         ("POST", "/authorize"), ("GET", "/callback")])
def test_other_requests_are_not_oauth_routes(off, method, path):
    assert off._handle_oauth_route(_event(method, path)) is None
