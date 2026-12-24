"""ENC-TSK-T73-0J (Part B step 3): EnableSearchNetworkV2 is the one switch of the shared search network.

Default false: gamma renders without NAT, NAT route, route table, security group and its self-ingress rule, and
production renders exactly as before (it never had them). The NAT address keeps DeletionPolicy Retain.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import cfn_env_resolver as r  # noqa: E402

TEMPLATE = ROOT / "infrastructure" / "cloudformation" / "02-compute.yaml"
NETWORK = {
    "OpenSearchIndexerNatGateway", "OpenSearchIndexerNatGatewayEip", "OpenSearchIndexerNatRoute",
    "OpenSearchIndexerSubnetRouteTable", "OpenSearchIndexerSecurityGroup",
    "OpenSearchIndexerSecurityGroupVpcEndpointIngress", "OpenSearchIndexerSubnetRouteTableAssociation",
}


def _rendered(overrides):
    t = r.load_template(TEMPLATE)
    ctx = r.ResolveContext(r.build_params(t, overrides), region=r.DEFAULT_REGION, imports={})
    r.evaluate_conditions(t, ctx)
    return t, {k for k, v in (t.get("Resources") or {}).items()
               if not v.get("Condition") or ctx.conditions.get(v["Condition"], False)}


class SearchNetworkSwitchTest(unittest.TestCase):
    def test_default_is_false(self):
        t = r.load_template(TEMPLATE)
        self.assertEqual(t["Parameters"]["EnableSearchNetworkV2"]["Default"], "false")

    def test_gamma_default_has_no_search_network(self):
        _, res = _rendered({"EnvironmentSuffix": "-gamma", "Environment": "gamma"})
        self.assertEqual(res & NETWORK, set())

    def test_gamma_switch_true_brings_it_back(self):
        _, res = _rendered({"EnvironmentSuffix": "-gamma", "Environment": "gamma", "EnableSearchNetworkV2": "true"})
        self.assertTrue(NETWORK - {"OpenSearchIndexerSubnetRouteTableAssociation"} <= res)

    def test_production_never_has_it(self):
        for v in ("false", "true"):
            _, res = _rendered({"EnvironmentSuffix": "", "EnableSearchNetworkV2": v})
            self.assertEqual(res & NETWORK, set())

    def test_address_is_retained(self):
        t = r.load_template(TEMPLATE)
        self.assertEqual(t["Resources"]["OpenSearchIndexerNatGatewayEip"]["DeletionPolicy"], "Retain")


if __name__ == "__main__":
    unittest.main()
