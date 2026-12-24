#!/usr/bin/env python3
"""ENC-ISS-A20: the pull request check must build ui-v2 with the settings the deploy build uses for that plane.

Both workflows' own shell is run here (with a stand-in for npm), so a setting added to one and not the other fails.
No network, no AWS.

Run: python3 -m unittest tools.test_ui_pr_build -v
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
REPO_VARS = {name: f"value-of-{name}" for name in (
    "VITE_APPSYNC_HTTP_HOST", "VITE_APPSYNC_REALTIME_HOST", "VITE_APPSYNC_API_KEY", "VITE_APPSYNC_AUTHED_NAMESPACE",
    "VITE_APPSYNC_HTTP_HOST_PROD", "VITE_APPSYNC_REALTIME_HOST_PROD", "VITE_APPSYNC_AUTHED_NAMESPACE_PROD")}
PROD_CALLBACK = "https://enceladus.jreese.net/api/v1/auth/callback"


def load(name: str) -> dict:
    return yaml.safe_load((ROOT / ".github" / "workflows" / name).read_text())


def step(job: dict, name_prefix: str) -> dict:
    found = [s for s in job["steps"] if s.get("name", "").startswith(name_prefix)]
    assert len(found) == 1, f"exactly one step named {name_prefix!r}, got {len(found)}"
    return found[0]


def resolve(env: dict) -> dict:
    """Literal values pass through; `${{ vars.X }}` reads the stand-in repo variables."""
    out = {}
    for key, value in env.items():
        match = re.fullmatch(r"\$\{\{\s*vars\.(\w+)\s*\}\}", str(value))
        out[key] = REPO_VARS[match.group(1)] if match else str(value)
    return out


def run_shell(script: str, env: dict) -> None:
    subprocess.run(["bash", "-c", script], check=True, capture_output=True, env={"PATH": os.environ["PATH"], **env})


def check_build_settings(base_ref: str) -> dict:
    build = step(load("ci.yml")["jobs"]["frontend-ui-v2"], "Build with the target plane")
    env = resolve({k: v for k, v in build["env"].items() if k != "BASE_REF"})
    with tempfile.TemporaryDirectory() as tmp:
        npm = Path(tmp) / "npm"
        dump = Path(tmp) / "env.json"
        npm.write_text('#!/usr/bin/env python3\nimport json, os, sys\n'
                       'assert sys.argv[1:] == ["run", "build"], sys.argv\n'
                       f'json.dump(dict(os.environ), open({str(dump)!r}, "w"))\n')
        npm.chmod(0o755)
        run_shell(build["run"], {**env, "BASE_REF": base_ref, "PATH": f"{tmp}:{os.environ['PATH']}"})
        seen = json.loads(dump.read_text())
    return {k: v for k, v in seen.items() if k.startswith("VITE_")}


def deploy_build_settings(plane: str) -> dict:
    job = load("_ui_deploy.yml")["jobs"]["build"]
    appsync = step(job, "Resolve AppSync realtime config")
    env = resolve({k: v for k, v in appsync["env"].items() if k not in ("TARGET_ENVIRONMENT", "REF_NAME")})
    with tempfile.NamedTemporaryFile("r") as github_env:
        run_shell(appsync["run"], {**env, "TARGET_ENVIRONMENT": plane, "REF_NAME": "v4/main",
                                   "GITHUB_ENV": github_env.name})
        settings = dict(line.split("=", 1) for line in github_env.read().splitlines())
    for key, value in step(job, "Build")["env"].items():
        if key == "VITE_OAUTH_REDIRECT_URI":  # a GitHub expression: production gets the callback, gamma ''
            assert PROD_CALLBACK in value
            settings[key] = PROD_CALLBACK if plane == "production" else ""
        else:
            settings[key] = str(value)
    return settings


class PullRequestBuild(unittest.TestCase):
    def test_into_v4_main_builds_with_the_gamma_settings(self):
        self.assertEqual(check_build_settings("v4/main"), deploy_build_settings("gamma"))

    def test_into_main_builds_with_the_production_settings(self):
        settings = check_build_settings("main")
        self.assertEqual(settings, deploy_build_settings("production"))
        self.assertEqual(settings["VITE_APPSYNC_API_KEY"], "")

    def test_build_still_ends_in_the_200_kb_limit(self):
        ui = ROOT / "frontend" / "ui-v2"
        scripts = json.loads((ui / "package.json").read_text())["scripts"]
        self.assertTrue(scripts["build"].endswith("npm run assert:bundle-budget"), scripts["build"])
        self.assertIn("const BUDGET_BYTES = 200 * 1024 ", (ui / "scripts" / "assert-bundle-budget.mjs").read_text())

    def test_the_build_step_cannot_be_skipped_or_publish(self):
        build = step(load("ci.yml")["jobs"]["frontend-ui-v2"], "Build with the target plane")
        self.assertNotIn("if", build)
        self.assertNotIn("continue-on-error", build)
        self.assertNotIn("aws ", build["run"])


if __name__ == "__main__":
    unittest.main()
