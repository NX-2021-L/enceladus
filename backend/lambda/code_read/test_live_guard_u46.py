"""ENC-TSK-U46: proof that no test under backend/lambda can reach a live system.

This file lives in code_read because CI runs that folder whole (ci.yml: pytest backend/lambda/code_read),
so these checks run on every pull request. It proves:

* a non-loopback connection or name lookup is refused, naming the address, and cannot be swallowed;
* loopback still works (stub servers are fine);
* live credentials and API bases are removed from the environment;
* the guard sits in backend/lambda/conftest.py behind backend/lambda/pytest.ini, and no function folder
  has an ini file of its own that would make it a separate pytest root;
* the guard is active when pytest is started INSIDE one function's folder (pytest loads a parent
  conftest.py only down from its rootdir), shown end to end in a subprocess.
"""
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import textwrap

import pytest

LAMBDA_ROOT = pathlib.Path(__file__).resolve().parents[1]
GUARD = sys.modules["_enc_live_guard"]  # loaded by backend/lambda/conftest.py


def test_guard_is_loaded_and_patching_the_socket_layer():
    assert GUARD._INSTALLED
    assert GUARD.MARKER == "ENC-TSK-U46 live-request guard"


def test_non_loopback_connect_is_refused_with_the_address():
    with GUARD.expect_refusals():
        with pytest.raises(GUARD.LiveRequestBlocked) as err:
            socket.create_connection(("203.0.113.7", 443), timeout=1)
        assert "203.0.113.7" in str(err.value)
        with pytest.raises(GUARD.LiveRequestBlocked):
            socket.socket(socket.AF_INET, socket.SOCK_STREAM).connect(("198.51.100.9", 80))
        with pytest.raises(GUARD.LiveRequestBlocked):
            socket.socket(socket.AF_INET, socket.SOCK_STREAM).connect_ex(("198.51.100.9", 80))
        assert len(GUARD.ATTEMPTS) == 3


def test_udp_sendto_a_non_loopback_address_is_refused():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        with GUARD.expect_refusals():
            with pytest.raises(GUARD.LiveRequestBlocked) as err:
                sock.sendto(b"x", ("203.0.113.7", 9))
            assert "203.0.113.7" in str(err.value)
        sock.sendto(b"x", ("127.0.0.1", 9))  # loopback datagram is fine
    finally:
        sock.close()


def test_name_lookup_of_a_live_host_is_refused_before_dns():
    with GUARD.expect_refusals():
        with pytest.raises(GUARD.LiveRequestBlocked) as err:
            socket.getaddrinfo("dynamodb.us-west-2.amazonaws.com", 443)
        assert "dynamodb.us-west-2.amazonaws.com" in str(err.value)
        with pytest.raises(GUARD.LiveRequestBlocked):
            socket.gethostbyname("example.com")


def test_the_refusal_cannot_be_swallowed_by_except_exception():
    swallowed = False
    with GUARD.expect_refusals():
        try:
            try:
                socket.create_connection(("203.0.113.7", 443), timeout=1)
            except Exception:  # what a lambda's "fail open" handler does
                swallowed = True
        except GUARD.LiveRequestBlocked:
            pass
    assert not swallowed


def test_attempts_outside_expect_refusals_are_recorded_for_the_session_check():
    mark = len(GUARD.ATTEMPTS)
    try:
        with pytest.raises(GUARD.LiveRequestBlocked):
            socket.create_connection(("203.0.113.8", 443), timeout=1)
        assert len(GUARD.ATTEMPTS) == mark + 1  # sessionfinish() would turn the run red
    finally:
        del GUARD.ATTEMPTS[mark:]  # this deliberate attempt must not fail the CI run itself


def test_loopback_still_works():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    try:
        client = socket.create_connection(server.getsockname(), timeout=2)
        client.close()
    finally:
        server.close()
    mark = len(GUARD.ATTEMPTS)
    socket.getaddrinfo("localhost", 80)
    assert len(GUARD.ATTEMPTS) == mark


def test_live_credentials_and_api_bases_are_removed_from_the_environment():
    env = {
        "ENCELADUS_COORDINATION_INTERNAL_API_KEY": "live",
        "COORDINATION_INTERNAL_API_KEY": "live",
        "TRACKER_API_BASE": "https://prod.example/api",
        "DOCUMENT_API_BASE": "https://prod.example/doc",
        "GITHUB_TOKEN": "t",
        "AWS_PROFILE": "enceladus-agent",
        "AWS_SESSION_TOKEN": "t",
        "AWS_ACCESS_KEY_ID": "AKIAREAL",
        "AWS_SECRET_ACCESS_KEY": "real",
        "NEO4J_URI": "bolt://prod:7687",
        "AWS_DEFAULT_REGION": "us-west-2",
        "HARMLESS_SETTING": "kept",
    }
    removed = GUARD.scrub_environment(env)
    for gone in ("ENCELADUS_COORDINATION_INTERNAL_API_KEY", "COORDINATION_INTERNAL_API_KEY", "TRACKER_API_BASE",
                 "DOCUMENT_API_BASE", "GITHUB_TOKEN", "AWS_PROFILE", "AWS_SESSION_TOKEN", "NEO4J_URI"):
        assert gone not in env and gone in removed, gone
    assert env["AWS_ACCESS_KEY_ID"] == "x" and env["AWS_SECRET_ACCESS_KEY"] == "x"
    assert env["AWS_EC2_METADATA_DISABLED"] == "true"
    assert env["AWS_DEFAULT_REGION"] == "us-west-2" and env["HARMLESS_SETTING"] == "kept"


def test_the_process_environment_was_scrubbed_before_this_module_was_imported():
    assert os.environ.get("ENCELADUS_COORDINATION_INTERNAL_API_KEY") is None
    assert os.environ.get("AWS_ACCESS_KEY_ID") == "x"
    assert os.environ.get("AWS_PROFILE") is None


def _function_folders():
    return sorted(p for p in LAMBDA_ROOT.iterdir() if p.is_dir() and not p.name.startswith((".", "__")))


def test_root_conftest_and_ini_exist_so_every_function_folder_is_covered():
    # pytest looks for an ini file from the starting directory upwards; this one makes backend/lambda the
    # rootdir for every function folder, and its conftest.py loads the guard.
    assert (LAMBDA_ROOT / "pytest.ini").exists()
    assert "_live_guard.py" in (LAMBDA_ROOT / "conftest.py").read_text()
    # a function folder with its own pytest.ini / tox.ini / setup.cfg / pyproject.toml would become its own
    # rootdir and silently lose the guard
    shadowing = []
    for folder in _function_folders():
        for name in ("pytest.ini", "tox.ini", "setup.cfg", "pyproject.toml"):
            if (folder / name).exists():
                shadowing.append(f"{folder.name}/{name}")
    assert not shadowing, f"these files make a function folder its own pytest rootdir and bypass the guard: {shadowing}"


def test_guard_is_active_when_pytest_starts_inside_one_function_folder(tmp_path):
    """Copy the guard and one real function-folder conftest into a scratch tree, add a test that reaches
    for a live address, and run pytest with that folder as the working directory."""
    scratch = tmp_path / "lambda"
    folder = scratch / "somefn"
    folder.mkdir(parents=True)
    for name in ("_live_guard.py", "conftest.py", "pytest.ini"):
        shutil.copy(LAMBDA_ROOT / name, scratch / name)
    (folder / "test_reaches_out.py").write_text(
        textwrap.dedent(
            """
            import socket

            def test_tries_a_live_host():
                socket.create_connection(("203.0.113.7", 443), timeout=1)

            def test_swallowing_it_still_fails_the_session():
                try:
                    socket.getaddrinfo("tracker.example.com", 443)
                except BaseException:
                    pass  # even a swallowed attempt turns the session red
            """
        )
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTEST")}
    env["ENCELADUS_COORDINATION_INTERNAL_API_KEY"] = "must-not-reach-the-test"
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--tb=line"],
        cwd=folder, env=env, capture_output=True, text=True, timeout=120,
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode != 0, out
    assert "203.0.113.7" in out, out
    assert "ENC-TSK-U46" in out, out
    # the swallowed lookup is caught by the session check even though the test itself "passed"
    assert "tracker.example.com" in out, out
