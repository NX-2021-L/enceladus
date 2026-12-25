"""ENC-TSK-U76: the required_checks field of a component, on the registry's handlers.

The world of fakes is in test_component_ownership_api.py.

Run: python3 -m pytest test_component_required_checks_u76.py -q
"""

import unittest

from test_component_ownership_api import (
    AGENT, APP, HUMAN, PRIVATE, Base, L, body_of, code_of, component, create_change, event, proposal_body,
)

FLOW = ".github/workflows/design-fidelity.yml"
ENTRY = f"{APP}:{FLOW}"


class RequiredChecksTests(Base):
    def setUp(self):
        super().setUp()
        self.github.files[APP].append(FLOW)

    def test_io_sets_it_on_an_existing_component_and_clears_it(self):
        self.seed(component("comp-ui"))
        resp = self.patch("comp-ui", {"required_checks": [f"ACME/App:{FLOW}", ENTRY]})
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual(self.row("comp-ui")["required_checks"], [ENTRY])
        self.assertEqual(self.patch("comp-ui", {"required_checks": []})["statusCode"], 200)
        self.assertEqual(self.row("comp-ui")["required_checks"], [])

    def test_an_agent_cannot_change_or_empty_it(self):
        self.seed(component("comp-ui", required_checks=[ENTRY]))
        for body in ({"required_checks": []}, {"required_checks": [ENTRY], "description": "x"}):
            resp = self.patch("comp-ui", body, claims=AGENT)
            self.assertEqual(resp["statusCode"], 403, resp["body"])
        self.assertEqual(self.row("comp-ui")["required_checks"], [ENTRY])

    def test_only_a_workflow_file_that_exists_is_stored(self):
        self.seed(component("comp-ui"))
        for value, code in (
            ([f"{APP}:.github/workflows/none.yml"], "CLAIM_PATH_NOT_FOUND"),
            ([f"{APP}:.github/workflows/*"], "CLAIM_SYNTAX"),
            ([f"{APP}:README.md"], "CLAIM_SYNTAX"),
            (["design-fidelity"], "CLAIM_SYNTAX"),
            ("design-fidelity", "CLAIM_SYNTAX"),
            ([f"{PRIVATE}:{FLOW}"], "CLAIM_REPO_UNKNOWN"),
            ([f"acme/none:{FLOW}"], "CLAIM_REPO_UNKNOWN"),
        ):
            with self.subTest(value=value):
                resp = self.patch("comp-ui", {"required_checks": value})
                self.assertEqual(code_of(resp), code, resp["body"])
        self.assertNotIn("required_checks", self.row("comp-ui"))

    def test_an_agent_may_propose_it_and_approval_stores_it(self):
        ref = self.proposed(proposal_body("comp-ui", [f"{APP}:web/**"], required_checks=[ENTRY]))
        self.assertEqual(self.view(ref)["required_checks"], [ENTRY])
        resp = self.approve(ref)
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual(self.row("comp-ui")["required_checks"], [ENTRY])

    def test_a_manifest_create_keeps_it_through_approval(self):
        change = create_change("comp-ui", [f"{APP}:web/**"], component_repo_dir="web", required_checks=[ENTRY])
        ref = self.proposed(self.manifest_body([change]))
        self.assertEqual(self.view(ref)["changes"][0]["required_checks"], [ENTRY])
        resp = self.approve(ref)
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual(self.row("comp-ui")["required_checks"], [ENTRY])

    def test_a_manifest_create_refuses_a_check_that_is_no_workflow_file(self):
        change = create_change("comp-ui", [f"{APP}:web/**"], component_repo_dir="web",
                               required_checks=[f"{APP}:README.md"])
        self.assertEqual(code_of(self.propose(self.manifest_body([change]))), "CLAIM_SYNTAX")

    def test_a_set_claims_change_refuses_required_checks_by_name(self):
        self.seed(component("comp-ui"))
        for value in ([ENTRY], []):
            change = {"action": "set_claims", "component_id": "comp-ui",
                      "ownership_claims": [f"{APP}:web/**"], "required_checks": value}
            resp = self.propose(self.manifest_body([change]))
            self.assertEqual(resp["statusCode"], 400, resp["body"])
            self.assertIn("changes[0].required_checks", resp["body"])

    def test_io_may_replace_the_list_at_approval(self):
        ref = self.proposed(proposal_body("comp-ui", [f"{APP}:web/**"], required_checks=[ENTRY]))
        self.assertEqual(self.approve(ref, {"required_checks": []})["statusCode"], 200)
        self.assertEqual(self.row("comp-ui")["required_checks"], [])

    def test_a_file_gone_before_approval_refuses_the_approval(self):
        ref = self.proposed(proposal_body("comp-ui", [f"{APP}:web/**"], required_checks=[ENTRY]))
        self.github.files[APP].remove(FLOW)
        L._ownership_api.store._tree_cache.clear()
        self.github.commits.clear()
        resp = self.approve(ref)
        self.assertEqual(code_of(resp), "CLAIM_PATH_NOT_FOUND", resp["body"])
        self.assertIsNone(self.row("comp-ui"))

    def test_create_stores_it(self):
        resp = L._handle_components_create(event({
            **proposal_body("comp-ui", [f"{APP}:web/**"]), "component_id": "comp-ui", "component_name": "Ui",
            "category": "lambda", "required_transition_type": "code", "required_checks": [ENTRY]}), HUMAN)
        self.assertEqual(resp["statusCode"], 201, resp["body"])
        self.assertEqual(body_of(resp)["component"]["required_checks"], [ENTRY])


if __name__ == "__main__":
    unittest.main()
