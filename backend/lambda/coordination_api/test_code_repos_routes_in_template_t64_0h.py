"""Every code-repos path coordination_api handles has a route in 03-api.yaml.

ENC-TSK-T64-0H: ENC-TSK-T64-0A added four coordination_api paths and the HTTP API had no route for them,
so the gateway answered 404 before the Lambda ran. This fails the build when that happens again for the
registry paths, and pins the four routes (and the two OPTIONS) the template must carry.
"""

import os
import re
import unittest

HERE = os.path.dirname(__file__)
TEMPLATE = os.path.join(HERE, "..", "..", "..", "infrastructure", "cloudformation", "03-api.yaml")
SOURCE = os.path.join(HERE, "lambda_function.py")

EXPECTED = {
    ("GET", "/api/v1/coordination/code-repos"),
    ("POST", "/api/v1/coordination/code-repos/seed"),
    ("GET", "/api/v1/coordination/projects/{}/code-repos"),
    ("PUT", "/api/v1/coordination/projects/{}/code-repos"),
    ("OPTIONS", "/api/v1/coordination/code-repos"),
    ("OPTIONS", "/api/v1/coordination/projects/{}/code-repos"),
}


def _norm(path: str) -> str:
    return re.sub(r"\{[^}]*\}", "{}", path)


def _template_routes():
    with open(TEMPLATE, encoding="utf-8") as fh:
        text = fh.read()
    keys = re.findall(r'RouteKey:\s*"?([A-Z]+) (/[^"\s]+)"?', text)
    return {(m, _norm(p)) for m, p in keys}


def _handled_registry_paths():
    """Path literals in coordination_api's router that name code-repos, regex groups as {}."""
    with open(SOURCE, encoding="utf-8") as fh:
        text = fh.read()
    out = set()
    for lit in re.findall(r'r?"(/api/v1/coordination/[^"\s]*code-repos[^"\s]*)"', text):
        out.add(re.sub(r"\([^)]*\)", "{}", lit))
    return out


class CodeReposRoutesInTemplateTests(unittest.TestCase):
    def test_every_handled_registry_path_has_a_route(self):
        handled = _handled_registry_paths()
        self.assertTrue(handled, "no code-repos path found in coordination_api; the scan is broken")
        routed = {p for _m, p in _template_routes()}
        missing = sorted(p for p in handled if p not in routed)
        self.assertEqual(missing, [], f"coordination_api handles these paths but 03-api.yaml has no route: {missing}")

    def test_template_carries_the_four_routes_and_two_options(self):
        have = _template_routes()
        missing = sorted(EXPECTED - have)
        self.assertEqual(missing, [], f"03-api.yaml is missing routes: {missing}")

    def test_scan_sees_the_handled_paths(self):
        self.assertEqual(
            _handled_registry_paths(),
            {"/api/v1/coordination/code-repos", "/api/v1/coordination/code-repos/seed",
             "/api/v1/coordination/projects/{}/code-repos"},
        )


if __name__ == "__main__":
    unittest.main()
