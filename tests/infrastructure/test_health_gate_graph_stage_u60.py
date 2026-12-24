"""ENC-TSK-U60: tools/pre-deploy-health-gate.sh reads live state in the compute PLAN job, before the change set that moves gamma's graph stage
exists. These tests pin the three wiring facts that keep the stage switch (and its way back) from deadlocking on the gate."""
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = (ROOT / "tools" / "pre-deploy-health-gate.sh").read_text()


class HealthGateGraphStageTests(unittest.TestCase):
    def test_script_is_valid_bash(self):
        subprocess.run(["bash", "-n", str(ROOT / "tools" / "pre-deploy-health-gate.sh")], check=True)

    def test_check_10_runs_in_pre_deploy_mode_and_the_negative_control_stays(self):
        m = re.search(r"GRAPH_ENGINE_ARGS=\(([^)]*)\)", SCRIPT)
        self.assertIsNotNone(m)
        self.assertIn("--pre-deploy", m.group(1))
        self.assertIn("--negative-control", m.group(1))

    def test_a_gamma_stack_renders_with_the_stage_from_envs_gamma_yaml_and_an_unreadable_value_fails_the_gate(self):
        self.assertIn("read_gamma_declaration(G.GAMMA_ENV_FILE)", SCRIPT)
        block = SCRIPT[SCRIPT.index("GRAPH_STAGE_PARAMS=()"):SCRIPT.index("if python3 \"${REPO_ROOT}/tools/env_parity_gate.py\"")]
        self.assertIn("GraphEngineStage=", block)
        self.assertIn("GraphDualWriteGraph=", block)
        self.assertIn("ERRORS=$((ERRORS + 1))", block)  # the else branch: never a silent default

    def test_the_apply_delta_check_gets_the_same_stage_parameters(self):
        call = SCRIPT[SCRIPT.index("tools/assert_apply_delta.py"):SCRIPT.index("--fail-on-delta")]
        self.assertIn("GRAPH_STAGE_PARAMS", call)

    def test_production_stacks_get_no_stage_parameters(self):
        start = SCRIPT.index("GRAPH_STAGE_PARAMS=()")
        gamma_arm = SCRIPT[start:SCRIPT.index("esac", start)]
        self.assertIn("*gamma*)", gamma_arm)
        self.assertEqual(SCRIPT.count("GraphEngineStage="), gamma_arm.count("GraphEngineStage="))  # only inside the gamma arm
        self.assertNotIn("GraphEngineStage=neo4j", SCRIPT)  # no literal stage anywhere: the value comes from the file


if __name__ == "__main__":
    unittest.main()
