"""ENC-TSK-U46: no test under backend/lambda may send a real request to a live system.

One conftest for every function folder. pytest finds backend/lambda/pytest.ini when it is started
inside a function's folder (it looks for an ini file in the starting directory and above), which makes
backend/lambda the rootdir, and loads this conftest. The guard is in _live_guard.py (read its header).
It is loaded by path, without importlib.util.module_from_spec, because several suites spy on that
function.
"""
import pathlib as _pl
import sys as _sys
import types as _types

_GUARD_PATH = _pl.Path(__file__).resolve().parent / "_live_guard.py"
_guard = _sys.modules.get("_enc_live_guard")
if _guard is None:
    _guard = _types.ModuleType("_enc_live_guard")
    _guard.__file__ = str(_GUARD_PATH)
    _sys.modules["_enc_live_guard"] = _guard
    exec(compile(_GUARD_PATH.read_text(), str(_GUARD_PATH), "exec"), _guard.__dict__)
_guard.activate()

# Opt-in fakes (not autouse), see the end of _live_guard.py.
offline_urlopen = _guard.offline_urlopen
offline_aws = _guard.offline_aws


def pytest_sessionfinish(session, exitstatus):
    _guard.sessionfinish(session, exitstatus)
