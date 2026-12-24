"""infrastructure/planes.yaml is the one declaration of the planes; the per-plane manifests and architecture.yaml must agree (ENC-TSK-T84)."""
import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def load(rel):
    return yaml.safe_load((ROOT / rel).read_text())


class PlanesDeclaration(unittest.TestCase):
    def setUp(self):
        self.planes = load("infrastructure/planes.yaml")["planes"]

    def test_two_planes(self):
        self.assertEqual(sorted(self.planes), ["gamma", "prod"])

    def test_environment_name_equals_plane_name(self):
        for name, plane in self.planes.items():
            self.assertEqual(plane["environment"], name)

    def test_manifests_agree(self):
        for name, plane in self.planes.items():
            m = load(plane["manifest"])
            self.assertEqual(m["env_name"], plane["environment"], name)
            self.assertEqual(m["environment"], plane["environment"], name)
            self.assertEqual(m.get("environment_suffix", ""), plane["suffix"], name)
            self.assertTrue(str(m["deploy_role_arn"]).endswith("role/" + plane["deploy_role"]), name)

    def test_architecture_env_plane_maps_each_environment_to_its_plane(self):
        env_plane = load("envs/architecture.yaml")["env_plane"]
        for name, plane in self.planes.items():
            self.assertEqual(env_plane[plane["environment"]], name)

    def test_gamma_branch_is_v4_main_and_prod_branch_is_main(self):
        self.assertEqual(self.planes["gamma"]["branch"], "v4/main")
        self.assertEqual(self.planes["prod"]["branch"], "main")

    def test_the_gamma_branch_name_is_not_renamed_in_workflows(self):
        deploy = (ROOT / ".github/workflows/_deploy.yml").read_text()
        self.assertIn("refs/heads/v4/main", deploy)
        self.assertFalse(re.search(r"refs/heads/gamma\b", deploy))


if __name__ == "__main__":
    unittest.main()
