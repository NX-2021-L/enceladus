"""ENC-TSK-U34: runs the three repo_add suites in CI.

They live beside the code they test, in folders CI does not run whole. CI does run this folder whole, so they are
started from here, each in its own process and folder (two of them import a module named lambda_function). No AWS,
no network: the credentials are fakes.
"""
import os
import subprocess
import sys

import pytest

LAMBDA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


@pytest.mark.parametrize("folder, suite", [
    ("shared_layer", "test_repo_add.py"),
    ("coordination_api", "test_repo_add_u34.py"),
    ("tracker_mutation", "test_repo_add_u34.py"),
])
def test_repo_add_suite(folder, suite):
    env = {**os.environ, "AWS_DEFAULT_REGION": "us-west-2", "AWS_EC2_METADATA_DISABLED": "true",
           "AWS_ACCESS_KEY_ID": "fake", "AWS_SECRET_ACCESS_KEY": "fake",
           "PYTHONPATH": os.path.join(LAMBDA, "shared_layer", "python")}
    for name in ("AWS_PROFILE", "AWS_SESSION_TOKEN"):
        env.pop(name, None)
    run = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", suite],
                         cwd=os.path.join(LAMBDA, folder), env=env, capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stdout[-4000:] + run.stderr[-2000:]
