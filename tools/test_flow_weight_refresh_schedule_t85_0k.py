"""ENC-TSK-T85-0K: the flow-weight refresh rule runs every 3 hours on gamma and keeps production's daily schedule."""
import re
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))

import cfn_env_resolver as R  # noqa: E402


class RefreshScheduleTests(unittest.TestCase):
    def schedule(self):
        t = R.load_template(REPO / "infrastructure" / "cloudformation" / "05-monitoring.yaml")
        return t["Resources"]["GraphFlowWeightRefreshRule"]["Properties"]["ScheduleExpression"]

    def test_gamma_every_three_hours_production_daily(self):
        expr = self.schedule()
        self.assertEqual(expr["Fn::If"][0], "IsGamma")
        gamma, prod = expr["Fn::If"][1], expr["Fn::If"][2]
        self.assertEqual(prod, "cron(30 9 * * ? *)")                       # production unchanged
        m = re.fullmatch(r"cron\((\d{1,2}) (\d{1,2})/3 \* \* \? \*\)", gamma)
        self.assertIsNotNone(m, gamma)
        minute, hour = int(m.group(1)), int(m.group(2))
        self.assertTrue(0 <= minute <= 59 and 0 <= hour <= 2)                # H/3 from hour H: 3 hours apart, H in 0..2
        self.assertNotIn(minute, (20, 31))                                    # slots other jobs use

    def test_the_condition_is_the_stack_gamma_condition(self):
        t = R.load_template(REPO / "infrastructure" / "cloudformation" / "05-monitoring.yaml")
        self.assertIn("IsGamma", t["Conditions"])


if __name__ == "__main__":
    unittest.main()
