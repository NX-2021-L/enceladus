"""ENC-TSK-T75-0N: the gamma 02-compute bundle.

(a) ten gamma alarms without an action are gone from gamma (four keep their production twin via IsProduction);
(b) ENC-ISS-983: three agent-store stream mappings to the graph sync function, gamma only, with only the stream
    read grants they need, and none of it in production;
(c) ENC-ISS-982: GraphSyncSqsTrigger MaximumConcurrency 2.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import cfn_env_resolver as r  # noqa: E402

TEMPLATE = ROOT / "infrastructure" / "cloudformation" / "02-compute.yaml"
GAMMA = {"EnvironmentSuffix": "-gamma", "Environment": "gamma"}
PROD = {"EnvironmentSuffix": "", "Environment": "production"}
TWINS = {"GovernanceDriftCheckErrorsAlarm", "RecomputeGovernanceErrorsAlarm", "GovernanceVersionDriftAlarm", "GraphConnectivityAlarm"}
GAMMA_ONLY = {"CorpusEntropyGdmpRemediationCostHeadroomAlarm", "CorpusEntropyEngineCostHeadroomAlarm",
              "IntentTrainingCostHeadroomAlarm", "UnlearningCostHeadroomAlarm", "GovernanceMartHeartbeatAlarm",
              "GovernanceMartScheduleDlqDepthAlarm"}
MAPPINGS = {"GraphSyncAgentSessionsStreamTrigger", "GraphSyncAgentTypesStreamTrigger", "GraphSyncAgentCredentialsStreamTrigger"}


def _render(overrides):
    t = r.load_template(TEMPLATE)
    ctx = r.ResolveContext(r.build_params(t, overrides), region=r.DEFAULT_REGION, imports={})
    r.evaluate_conditions(t, ctx)
    out = {}
    for lid, res in (t.get("Resources") or {}).items():
        c = res.get("Condition")
        if c and not ctx.conditions.get(c, False):
            continue
        out[lid] = r.resolve(res.get("Properties"), ctx)
    return out


class ComputeBundleTest(unittest.TestCase):
    def test_gamma_has_no_alarm_of_the_ten(self):
        g = set(_render(GAMMA))
        self.assertEqual(g & (TWINS | GAMMA_ONLY), set())

    def test_production_keeps_the_four_twins_and_has_none_of_the_gamma_only(self):
        p = set(_render(PROD))
        self.assertTrue(TWINS <= p)
        self.assertEqual(p & GAMMA_ONLY, set())

    def test_agent_mappings_gamma_only(self):
        self.assertTrue(MAPPINGS <= set(_render(GAMMA)))
        self.assertEqual(MAPPINGS & set(_render(PROD)), set())
        self.assertNotIn("GraphSyncAgentOnFailureQueue", _render(PROD))

    def test_agent_stream_grants_only_in_gamma_role(self):
        def sids(plane):
            role = _render(plane)["GraphSyncRole"]
            out = set()
            for pol in role["Policies"]:
                for st in pol["PolicyDocument"]["Statement"]:
                    if isinstance(st, dict) and st.get("Sid"):
                        out.add(st["Sid"])
            return out
        want = {"ReadAgentSessionsStream", "ReadAgentTypesStream", "ReadAgentCredentialsStream"}
        self.assertTrue(want <= sids(GAMMA))
        self.assertEqual(want & sids(PROD), set())

    def test_sqs_trigger_cap(self):
        for plane in (GAMMA, PROD):
            self.assertEqual(_render(plane)["GraphSyncSqsTrigger"]["ScalingConfig"]["MaximumConcurrency"], 2)


if __name__ == "__main__":
    unittest.main()
