"""ENC-TSK-T66-0U: gamma's checkout service can read the component registry (web.verify answered REGISTRY_UNAVAILABLE).

Text checks on infrastructure/cloudformation/02-compute.yaml, no YAML parser and no AWS: the function carries a
gamma-only COMPONENTS_TABLE (the key is not rendered at all on production), and the gamma-only role policy grants
dynamodb:GetItem on exactly that one table and nothing else for it.
"""
import os
import re
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
TEMPLATE = open(os.path.join(ROOT, "infrastructure", "cloudformation", "02-compute.yaml"), encoding="utf-8").read()


def block(start, end):
    i = TEMPLATE.index(start)
    return TEMPLATE[i: TEMPLATE.index(end, i + 1)]


FUNCTION = block("\n  CheckoutServiceFunction:", "\n  CheckoutServiceRoleAgentSessionsGammaAccess:")
POLICY = block("\n  CheckoutServiceRoleAgentSessionsGammaAccess:", "\n  CheckoutServiceRoleInvokeTrackerLive:")


class ComputeTemplateTests(unittest.TestCase):
    def test_the_variable_is_gamma_only(self):
        lines = [l for l in FUNCTION.splitlines() if re.match(r"^\s+COMPONENTS_TABLE:", l)]
        self.assertEqual(len(lines), 1)
        self.assertEqual(
            lines[0].strip(),
            'COMPONENTS_TABLE: !If [IsGamma, !Sub "component-registry${EnvironmentSuffix}", !Ref "AWS::NoValue"]',
        )

    def test_no_other_resource_gets_the_variable(self):
        # the other functions that carry it (lines before the checkout service) were there already and are unchanged
        self.assertEqual(TEMPLATE.count("COMPONENTS_TABLE: !If [IsGamma"), 1)

    def test_the_policy_is_gamma_only_and_grants_one_get_item_on_one_table(self):
        self.assertRegex(POLICY, r"\n    Condition: IsGamma\n")
        statement = block_after(POLICY, "- Sid: ComponentRegistryGammaRead")
        self.assertIn("Effect: Allow", statement)
        self.assertEqual(re.findall(r"- (dynamodb:[A-Za-z*]+)", statement), ["dynamodb:GetItem"])
        resources = re.findall(r"Resource:\s*(.+)", statement)
        self.assertEqual(resources, ['!Sub "arn:aws:dynamodb:${AWS::Region}:${AWS::AccountId}:table/component-registry${EnvironmentSuffix}"'])
        self.assertNotIn("/index/", statement)

    def test_the_other_statements_of_the_policy_are_as_they_were(self):
        sids = re.findall(r"- Sid: (\w+)", POLICY)
        self.assertEqual(sids, ["AgentSessionsGammaAccess", "ProjectsGammaRead", "ComponentRegistryGammaRead", "InvokeTrackerMutationLive"])


def block_after(text, marker):
    i = text.index(marker)
    rest = text[i + len(marker):]
    m = re.search(r"\n          - Sid: |\n  # |\n  [A-Z]", rest)
    return marker + (rest[: m.start()] if m else rest)


if __name__ == "__main__":
    unittest.main()
