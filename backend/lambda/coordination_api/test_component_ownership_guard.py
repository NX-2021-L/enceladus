"""Who may write ownership (ENC-TSK-U25-0H, BRD R4.10, ENC-ISS-979).

Every field that decides what a component owns is refused for the shared internal
key, a managed token and a machine sign-in, and allowed for the allowlisted human.
The checkout service's own type writes still pass.
"""

import importlib.util
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
_SPEC = importlib.util.spec_from_file_location(
    "coordination_lambda",
    os.path.join(os.path.dirname(__file__), "lambda_function.py"),
)
coordination_lambda = importlib.util.module_from_spec(_SPEC)
assert _SPEC and _SPEC.loader
sys.modules[_SPEC.name] = coordination_lambda
_SPEC.loader.exec_module(coordination_lambda)

HUMAN_CLIENT = "human-pwa-client"
HUMAN_EMAIL = "io@example.com"
ASSISTANT_KEY = "assistant-key"

HUMAN_CLAIMS = {
    "auth_mode": "cognito", "token_use": "id", "aud": HUMAN_CLIENT,
    "email": HUMAN_EMAIL, "sub": "sub-io",
}
REFUSED = {
    "internal-key": {"auth_mode": "internal-key", "sub": "agent"},
    "managed-token": {"auth_mode": "managed-token", "sub": "agent"},
    "machine-cognito": dict(HUMAN_CLAIMS, email="terminal-agent@enceladus.internal", sub="sub-machine"),
    "access-token": {"auth_mode": "cognito", "token_use": "access", "client_id": HUMAN_CLIENT, "email": HUMAN_EMAIL},
    "non-allowlisted-human": dict(HUMAN_CLAIMS, email="someone-else@example.com"),
    "no-auth-mode": {"sub": "agent"},
}

# One plausible value for each field the guard must cover.
GUARDED_FIELDS = {
    "ownership_claims": ["NX-2021-L/enceladus:tools/**"],
    "component_repo_dir": "tools",
    "component_class": "physical",
    "component_address_class": "aws_arn",
    "component_address": "arn:aws:lambda:us-west-2:000000000000:function:x",
    "github_repo": "NX-2021-L/enceladus",
    "lifecycle_status": "production",
    "status": "active",
    "project_id": "enceladus",
    "component_id": "comp-other",
    "transition_type": "code",
    "required_transition_type": "documentation",
}


def _event(body, assistant=False):
    headers = {"x-checkout-assistant-key": ASSISTANT_KEY} if assistant else {}
    return {"body": json.dumps(body), "headers": headers}


def _code(resp):
    body = json.loads(resp.get("body") or "{}")
    return body.get("code") or (body.get("error_envelope") or {}).get("code")


class OwnershipGuardTests(unittest.TestCase):
    def setUp(self):
        L = coordination_lambda
        self.ddb = mock.MagicMock()
        self.ddb.exceptions.ConditionalCheckFailedException = type("CCFE", (Exception,), {})
        self.ddb.scan.return_value = {"Items": []}
        self.ddb.get_item.return_value = {}
        for p in (
            mock.patch.object(L, "_load_escalation_approver_allowlist", return_value={HUMAN_EMAIL}),
            mock.patch.object(L, "_escalation_human_client_ids", return_value={HUMAN_CLIENT}),
            mock.patch.object(L, "CHECKOUT_ASSISTANT_KEY", ASSISTANT_KEY),
            mock.patch.object(L, "_get_ddb", return_value=self.ddb),
        ):
            p.start()
            self.addCleanup(p.stop)

    def _assert_nothing_written(self):
        self.ddb.update_item.assert_not_called()
        self.ddb.put_item.assert_not_called()
        self.ddb.delete_item.assert_not_called()
        self.ddb.transact_write_items.assert_not_called()

    def test_each_guarded_field_is_refused_for_every_non_human(self):
        for field, value in GUARDED_FIELDS.items():
            for name, claims in REFUSED.items():
                with self.subTest(field=field, principal=name):
                    resp = coordination_lambda._handle_components_update(
                        "comp-x", _event({field: value}), claims
                    )
                    self.assertEqual(resp["statusCode"], 403)
                    self.assertEqual(_code(resp), "COMPONENT_DECIDER_REQUIRED")
        self._assert_nothing_written()

    def test_a_guarded_field_beside_an_open_one_is_still_refused(self):
        resp = coordination_lambda._handle_components_update(
            "comp-x",
            _event({"description": "harmless", "component_repo_dir": "tools"}),
            REFUSED["internal-key"],
        )
        self.assertEqual(resp["statusCode"], 403)
        self._assert_nothing_written()

    def test_human_decider_passes_the_guard_for_each_field(self):
        for field, value in GUARDED_FIELDS.items():
            with self.subTest(field=field):
                resp = coordination_lambda._handle_components_update(
                    "comp-x", _event({field: value}), HUMAN_CLAIMS
                )
                self.assertNotEqual(_code(resp), "COMPONENT_DECIDER_REQUIRED")

    def test_assistant_key_cannot_touch_identity_or_ownership(self):
        for field, value in GUARDED_FIELDS.items():
            if field in ("transition_type", "required_transition_type"):
                continue
            with self.subTest(field=field):
                resp = coordination_lambda._handle_components_update(
                    "comp-x",
                    _event({"transition_type": "code", field: value}, assistant=True),
                    REFUSED["internal-key"],
                )
                self.assertEqual(resp["statusCode"], 403)
                self.assertEqual(_code(resp), "COMPONENT_DECIDER_REQUIRED")
        self._assert_nothing_written()

    def test_checkout_service_type_write_still_passes_the_guard(self):
        for body in (
            {"transition_type": "code", "assistant_reason": "checkout"},
            {"required_transition_type": "code", "assistant_reason": "checkout"},
        ):
            with self.subTest(body=sorted(body)):
                resp = coordination_lambda._handle_components_update(
                    "comp-x", _event(body, assistant=True), REFUSED["internal-key"]
                )
                self.assertNotEqual(_code(resp), "COMPONENT_DECIDER_REQUIRED")


if __name__ == "__main__":
    unittest.main()
