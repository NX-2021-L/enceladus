"""ENC-TSK-U46: no test under backend/lambda may send a real request to a live system.

Why: a suite that imports a function module and calls its default API base talks to
production, signed with whatever credential the developer's shell exports (the merge desk
found checkout_service tests PATCHing a real task; same kind of fault as ENC-ISS-894).

What this guard does, once per process, before any test module is imported:

1. Removes live credentials and API bases from the environment (see _SCRUB_*), sets dummy
   AWS credentials, a region, and switches the instance-metadata lookup off.
2. Refuses every network connection and every name lookup that is not loopback or a local
   socket. The refusal is LiveRequestBlocked, a BaseException: code with `except Exception`
   cannot swallow it, so the test fails loudly with the address it wanted.
3. Records every attempt; pytest_sessionfinish (called by the conftest that loads this file)
   turns the exit status red if an attempt was made and not declared with expect_refusals(),
   even if something swallowed the exception.

backend/lambda/conftest.py loads this file by path, and backend/lambda/pytest.ini makes backend/lambda the pytest
rootdir whenever pytest starts in or under it, so the guard is active when pytest is started inside one
function's folder (pytest loads a parent conftest.py only down from its rootdir). It is NOT active under
`python -m unittest` (no conftest is read; ENC-ISS-991 open remainder). code_read/test_live_guard_u46.py (CI
runs that folder whole) proves the refusal, the ini and conftest, and that no function folder has an ini of its own.
"""
from __future__ import annotations

import contextlib
import io
import ipaddress
import os
import re
import socket
import sys

MARKER = "ENC-TSK-U46 live-request guard"

# Credentials: any variable whose name matches is removed.
_SCRUB_CREDENTIALS = re.compile(
    r"(API_KEY|APIKEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|CREDENTIAL|SESSION_COOKIE|_SCI$|_CLAIM|ACCESS_KEY)",
    re.IGNORECASE,
)
# API bases and endpoints: any variable whose name matches is removed.
_SCRUB_BASES = re.compile(
    r"(_API_BASE|_API_URL|_BASE_URL|_ENDPOINT|_ENDPOINT_URL|_GATEWAY_URL|^TRACKER_API|^COORDINATION_API|"
    r"^NEO4J_|^FALKOR|_HOST$|_BOLT|_URI$)",
    re.IGNORECASE,
)
# Names that must survive (not credentials, not live addresses).
_KEEP = {
    "AWS_DEFAULT_REGION",
    "AWS_REGION",
    "PYTHONPATH",
    "PATH",
    "HOME",
    "PYTEST_CURRENT_TEST",
    "AWS_EC2_METADATA_DISABLED",
}
_AWS_AUTH = (
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_SESSION_TOKEN",
    "AWS_SECURITY_TOKEN",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_ROLE_ARN",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_CONFIG_FILE",
)


class LiveRequestBlocked(BaseException):
    """A test tried to reach a non-loopback address. BaseException on purpose: not swallowable
    by `except Exception`."""


ATTEMPTS: list[str] = []
_EXPECTING = 0
_ORIGINALS: dict = {}
_INSTALLED = False


def scrub_environment(env=None) -> list[str]:
    """Remove live credentials / API bases from env (default os.environ); return removed names."""
    env = os.environ if env is None else env
    removed = []
    for name in list(env.keys()):
        if name in _KEEP:
            continue
        if _SCRUB_CREDENTIALS.search(name) or _SCRUB_BASES.search(name):
            removed.append(name)
            del env[name]
    for name in _AWS_AUTH:
        if name in env:
            removed.append(name)
            del env[name]
    env["AWS_ACCESS_KEY_ID"] = "x"
    env["AWS_SECRET_ACCESS_KEY"] = "x"
    env["AWS_EC2_METADATA_DISABLED"] = "true"
    env.setdefault("AWS_DEFAULT_REGION", "us-west-2")
    return removed


_LOCAL_NAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback", "", "testserver"}


def _is_local_host(host) -> bool:
    if host is None:
        return True
    if isinstance(host, (bytes, bytearray)):
        host = host.decode("ascii", "ignore")
    host = str(host).strip().strip("[]").lower()
    if host in _LOCAL_NAMES or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return False
    return ip.is_loopback or str(ip) in ("0.0.0.0", "::")


def _refuse(what: str, target) -> None:
    text = f"{what} {target!r}"
    ATTEMPTS.append(text)
    raise LiveRequestBlocked(
        f"ENC-TSK-U46: a test tried to reach a live address ({text}). Tests may talk to loopback only; "
        "use a fake (moto, a stub server on 127.0.0.1, monkeypatch of the HTTP call)."
    )


def _address_host(address):
    if isinstance(address, (tuple, list)) and address:
        return address[0]
    return address  # str path (AF_UNIX) or bytes


def install() -> None:
    """Patch socket once per process. Idempotent."""
    global _INSTALLED
    if _INSTALLED:
        return
    _INSTALLED = True
    _ORIGINALS.update(
        connect=socket.socket.connect,
        connect_ex=socket.socket.connect_ex,
        sendto=socket.socket.sendto,
        getaddrinfo=socket.getaddrinfo,
        gethostbyname=socket.gethostbyname,
        gethostbyname_ex=socket.gethostbyname_ex,
        create_connection=socket.create_connection,
    )

    def _sock_check(self, address):
        if getattr(self, "family", None) == getattr(socket, "AF_UNIX", object()):
            return
        if not _is_local_host(_address_host(address)):
            _refuse("connect", address)

    def connect(self, address):
        _sock_check(self, address)
        return _ORIGINALS["connect"](self, address)

    def connect_ex(self, address):
        _sock_check(self, address)
        return _ORIGINALS["connect_ex"](self, address)

    def sendto(self, data, *args):
        # UDP: the destination is the last argument (sendto(data, addr) or sendto(data, flags, addr))
        if args and not (getattr(self, "family", None) == getattr(socket, "AF_UNIX", object())):
            if not _is_local_host(_address_host(args[-1])):
                _refuse("send", args[-1])
        return _ORIGINALS["sendto"](self, data, *args)

    def getaddrinfo(host, *a, **k):
        if not _is_local_host(host):
            _refuse("name lookup", host)
        return _ORIGINALS["getaddrinfo"](host, *a, **k)

    def gethostbyname(host):
        if not _is_local_host(host):
            _refuse("name lookup", host)
        return _ORIGINALS["gethostbyname"](host)

    def gethostbyname_ex(host):
        if not _is_local_host(host):
            _refuse("name lookup", host)
        return _ORIGINALS["gethostbyname_ex"](host)

    def create_connection(address, *a, **k):
        if not _is_local_host(_address_host(address)):
            _refuse("connect", address)
        return _ORIGINALS["create_connection"](address, *a, **k)

    socket.socket.connect = connect
    socket.socket.connect_ex = connect_ex
    socket.socket.sendto = sendto
    socket.getaddrinfo = getaddrinfo
    socket.gethostbyname = gethostbyname
    socket.gethostbyname_ex = gethostbyname_ex
    socket.create_connection = create_connection


@contextlib.contextmanager
def expect_refusals():
    """For the guard's own proof test: attempts made inside are expected and not counted."""
    global _EXPECTING
    mark = len(ATTEMPTS)
    _EXPECTING += 1
    try:
        yield
    finally:
        _EXPECTING -= 1
        del ATTEMPTS[mark:]


def activate() -> list[str]:
    removed = scrub_environment()
    install()
    return removed


def sessionfinish(session, exitstatus) -> None:
    """Call from pytest_sessionfinish: an unexpected attempt fails the run even if swallowed."""
    if ATTEMPTS and not _EXPECTING and not getattr(session, "_enc_live_guard_reported", False):
        session._enc_live_guard_reported = True
        tr = session.config.pluginmanager.get_plugin("terminalreporter")
        lines = ["", f"{MARKER}: {len(ATTEMPTS)} attempt(s) to reach a live address (tests may use loopback only):"]
        lines += [f"  - {a}" for a in ATTEMPTS[:20]]
        if tr is not None:
            for ln in lines:
                tr.write_line(ln, red=True)
        else:
            print("\n".join(lines), file=sys.stderr)
        session.exitstatus = 1


# ---------------------------------------------------------------------------
# Opt-in fakes. A test that needs a stand-in for a live system asks for one of these (via
# @pytest.mark.usefixtures("offline_urlopen") on a test or class). They are NOT autouse:
# a new test that forgets its fake still fails loudly instead of being silently absorbed.
# ---------------------------------------------------------------------------
import pytest  # noqa: E402


class _FakeUrlopenCalls(list):
    """Requests the code under test tried to send (method, url) while a fake was installed."""


@pytest.fixture
def offline_urlopen(monkeypatch):
    """urllib.request.urlopen answers like an unreachable service (URLError), and records the request.

    The function modules wrap this call and map it to a 503 'unavailable' answer, which is what the
    tests that use this fake already tolerate. Nothing leaves the process.
    """
    import urllib.error
    import urllib.request

    calls = _FakeUrlopenCalls()

    def _fake(req, *a, **k):
        method = getattr(req, "get_method", lambda: "GET")()
        url = getattr(req, "full_url", str(req))
        calls.append((method, url))
        raise urllib.error.URLError("unreachable (offline test fake, ENC-TSK-U46)")

    monkeypatch.setattr(urllib.request, "urlopen", _fake)
    return calls


class _NullRaw(io.BytesIO):
    def stream(self, *a, **k):
        data = self.read()
        if data:
            yield data


@pytest.fixture
def offline_aws(monkeypatch):
    """Every boto3 call is answered in process with HTTP 200 and an empty JSON object, and recorded.

    DynamoDB get_item then reads as 'no item', put_item/update_item/transact_write succeed, SQS/SNS/
    Lambda JSON calls return {}. Nothing leaves the process. Tests that need real data patch the
    client method themselves; this fake only makes the 'no live AWS' case explicit.
    """
    from botocore.awsrequest import AWSResponse
    from botocore.httpsession import URLLib3Session

    calls = []

    def _send(self, request):
        calls.append((request.method, request.url, request.headers.get("X-Amz-Target")))
        return AWSResponse(request.url, 200, {"Content-Type": "application/x-amz-json-1.0"}, _NullRaw(b"{}"))

    monkeypatch.setattr(URLLib3Session, "send", _send)
    return calls
