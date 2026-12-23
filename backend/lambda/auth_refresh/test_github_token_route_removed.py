"""ENC-TSK-T62 / ENC-ISS-934: the browser GitHub token route is gone.

GET /api/v1/auth/github-token used to return a full GitHub App installation
token to any request that carried a cookie named ``enceladus_id_token``; the
cookie was never verified and the gateway route had no authorizer. The route
is removed, not narrowed (BRD DOC-DAA271DB76AF, D-19).

These tests hold four things:
  1. the Lambda answers the old path with 404/405, with and without a cookie,
     and never returns a token or reaches the network;
  2. the handler, the minting wrappers and the App config are gone from the
     module, so no later route can return a GitHub credential by accident;
  3. no CloudFormation template declares the route key;
  4. the dictionary contract and the browser callers are gone.

Nothing here calls a live endpoint. Every value is synthetic.
"""
import importlib.util
import json
import pathlib
import re
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "shared_layer" / "python"))
sys.path.insert(0, str(HERE.parent / "shared_layer"))
spec = importlib.util.spec_from_file_location("auth_refresh_lf_no_github_token", HERE / "lambda_function.py")
lf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lf)

ROOT = HERE.parents[2]
ROUTE_PATH = "/api/v1/auth/github-token"
ID_COOKIE = "enceladus_id_token=ID.synthetic.value"  # synthetic, never a real token
SENTINEL = "ghs_SYNTHETIC_SENTINEL_never_a_real_token"

PATHS = [ROUTE_PATH, ROUTE_PATH + "/", "/github-token", "/prod" + ROUTE_PATH]


def _event(path=ROUTE_PATH, method="GET", cookies=(), cookie_header=None):
    """HTTP API v2 event; cookies arrive in event.cookies, in the header, or both."""
    headers = {"origin": "https://enceladus.jreese.net"}
    if cookie_header is not None:
        headers["cookie"] = cookie_header
    return {
        "requestContext": {"http": {"method": method, "path": path}},
        "headers": headers,
        "cookies": list(cookies),
    }


def _rest_event(path=ROUTE_PATH, method="GET", cookie_header=None):
    """REST-style (payload 1.0) event shape, which lambda_handler also accepts."""
    headers = {}
    if cookie_header is not None:
        headers["Cookie"] = cookie_header
    return {"httpMethod": method, "path": path, "headers": headers}


@pytest.fixture(autouse=True)
def tripwires(monkeypatch):
    """Fail the test if anything mints an App token or opens a connection."""
    calls = []

    def _boom(*args, **kwargs):
        calls.append(args)
        raise AssertionError("github-token path reached a mint or the network")

    monkeypatch.setattr(lf.urllib.request, "urlopen", _boom)
    try:
        from enceladus_shared import github_app_auth
    except ImportError:  # shared layer absent: nothing to mint with
        github_app_auth = None
    if github_app_auth is not None:
        monkeypatch.setattr(github_app_auth, "get_installation_token", lambda *a, **k: SENTINEL)
        monkeypatch.setattr(github_app_auth, "generate_app_jwt", lambda *a, **k: SENTINEL)
    # If the handler is ever restored, its minting names resolve to a stub, so
    # this suite fails on the assertions below and can never mint a real token.
    for name in (
        "_get_installation_token",
        "_generate_app_jwt",
        "_shared_get_installation_token",
        "_shared_generate_app_jwt",
    ):
        if hasattr(lf, name):
            monkeypatch.setattr(lf, name, lambda *a, **k: SENTINEL)
    yield calls
    assert calls == []


def _assert_refused(r):
    assert r["statusCode"] in (404, 405), r
    raw = r.get("body") or ""
    body = json.loads(raw) if raw else {}
    assert body.get("success") is False
    assert "token" not in body
    assert "expires_in" not in body
    assert SENTINEL not in raw
    assert "ghs_" not in raw and "ghu_" not in raw and "github_pat_" not in raw
    assert not r.get("cookies")


@pytest.mark.parametrize("path", PATHS)
def test_get_without_a_cookie_is_refused(path):
    _assert_refused(lf.lambda_handler(_event(path=path), None))
    _assert_refused(lf.lambda_handler(_rest_event(path=path), None))


@pytest.mark.parametrize("path", PATHS)
def test_get_with_the_id_token_cookie_is_refused(path):
    # The exact request the old handler answered with a live credential.
    _assert_refused(lf.lambda_handler(_event(path=path, cookies=[ID_COOKIE]), None))
    _assert_refused(lf.lambda_handler(_event(path=path, cookie_header=ID_COOKIE), None))
    _assert_refused(lf.lambda_handler(_rest_event(path=path, cookie_header=ID_COOKIE), None))


def test_get_with_every_auth_cookie_is_refused():
    cookies = [ID_COOKIE, "enceladus_refresh_token=RT.synthetic", "enceladus_session_at=1"]
    _assert_refused(lf.lambda_handler(_event(cookies=cookies), None))
    _assert_refused(lf.lambda_handler(_event(cookie_header="; ".join(cookies)), None))


@pytest.mark.parametrize("method", ["HEAD", "PUT", "PATCH", "DELETE"])
def test_other_non_post_methods_are_refused(method):
    _assert_refused(lf.lambda_handler(_event(method=method, cookies=[ID_COOKIE]), None))


def test_handler_and_minting_are_gone_from_the_module():
    for name in (
        "_handle_github_token",
        "_get_installation_token",
        "_generate_app_jwt",
        "_GITHUB_APP_CONFIG",
        "GitHubAppConfig",
        "GITHUB_APP_ID",
        "GITHUB_INSTALLATION_ID",
        "GITHUB_PRIVATE_KEY_SECRET",
    ):
        assert not hasattr(lf, name), f"{name} is back in auth_refresh"
    src = (HERE / "lambda_function.py").read_text()
    code = src.split('"""', 2)[2]  # everything after the module docstring
    assert "github" not in code.lower()
    assert "installation" not in code.lower()
    assert "secretsmanager" not in code.lower()
    # passkeys.py is hosted by this module and must not reach for a mint either.
    assert "github" not in (HERE / "passkeys.py").read_text().lower()


def test_no_template_declares_the_route():
    cfn = ROOT / "infrastructure" / "cloudformation"
    templates = sorted(cfn.glob("*.yaml")) + sorted(cfn.glob("*.yml")) + sorted(cfn.glob("*.json"))
    assert (cfn / "03-api.yaml") in templates
    for path in templates:
        text = path.read_text()
        assert "github-token" not in text, f"{path.name} still declares the browser token route"
        assert "RouteAuthGitHubToken" not in text, f"{path.name} still has RouteAuthGitHubToken"


def test_dictionary_contract_is_removed():
    data = json.loads(
        (ROOT / "backend" / "lambda" / "coordination_api" / "governance_data_dictionary.json").read_text()
    )
    assert "auth.github_installation_token" not in data["entities"]


def test_no_browser_code_requests_the_route():
    literal = re.compile(r"""['"`][^'"`\n]*/auth/github-token""")
    for app in ("ui", "ui-v2"):
        src = ROOT / "frontend" / app / "src"
        if not src.is_dir():
            continue
        for path in src.rglob("*"):
            if path.suffix not in {".ts", ".tsx", ".js", ".jsx"}:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            assert not literal.search(text), f"{path.relative_to(ROOT)} still requests the route"
    assert not (ROOT / "frontend" / "ui" / "src" / "api" / "githubToken.ts").exists()
