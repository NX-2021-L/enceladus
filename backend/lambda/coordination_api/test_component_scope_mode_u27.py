"""The mode of the component scope check in the coordination API (ENC-PLN-116 stage S3;
contract DOC-BAB9E188BDBD section 6): the row, who may write it, and the reads of it.

Same harness as test_component_ownership_api.py: no network, no AWS.
"""

import json
import unittest
from unittest import mock

from test_component_ownership_api import (
    AGENT, API, APP, HUMAN, KIT, L, PRIVATE, Base, body_of, claims_of, code_of, component, event,
)

store = API.store
ROUTE = "/api/v1/coordination/components/scope-mode"
APP_KEY = f"ownership-mode#{APP}"


class ScopeModeBase(Base):
    def setUp(self):
        super().setUp()
        self.seed(component("comp-api"))
        self.assertEqual(self.patch("comp-api", {"ownership_claims": claims_of("api/**")})["statusCode"], 200)
        self.transactions.clear()

    def write(self, repo=APP, mode="enforce", stage="A", version=0, claims=HUMAN, **over):
        body = {"repo": repo, "mode": mode, "stage": stage, **over}
        if version is not None:
            body["expected_version"] = version
        return API.write_scope_mode(L._HOST, event(body), claims)


class ModeRowTests(ScopeModeBase):
    def test_is_ownership_row(self):
        self.assertTrue(store.is_ownership_row({"record_kind": "scope_mode"}))
        self.assertTrue(store.is_ownership_row({"record_kind": {"S": "scope_mode"}}))

    def test_one_row_per_repository_and_one_for_checks_with_none(self):
        self.assertEqual(store.scope_mode_key("Acme/App"), APP_KEY)
        self.assertEqual(store.scope_mode_key("*"), "ownership-mode#*")

    def test_only_io_writes_it(self):
        for claims in (AGENT, {**HUMAN, "email": "someone@example.com"}, {**HUMAN, "token_use": "access"}, {}):
            resp = self.write(claims=claims)
            self.assertEqual((resp["statusCode"], code_of(resp)), (403, "COMPONENT_DECIDER_REQUIRED"), claims)
        self.assertEqual(self.transactions, [])
        self.assertIsNone(self.row(APP_KEY))

    def test_the_write_and_its_version(self):
        resp = self.write(repo="ACME/APP")
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        out = body_of(resp)
        self.assertEqual((out["repo"], out["mode"], out["stage"], out["version"], out["updated_by"]),
                         (APP, "enforce", "A", 1, HUMAN["email"]))
        row = self.row(APP_KEY)
        self.assertEqual({k: row[k] for k in ("record_kind", "repo", "mode", "stage", "updated_by")},
                         {"record_kind": "scope_mode", "repo": APP, "mode": "enforce", "stage": "A",
                          "updated_by": HUMAN["email"]})
        self.assertEqual(int(row["version"]), 1)
        self.assertTrue(row["updated_at"].endswith("Z"))
        self.assertNotIn("project_id", row)
        self.assertNotIn("category", row)
        stale = self.write(mode="observe", version=0)
        self.assertEqual((stale["statusCode"], body_of(stale)["version"]), (412, 1), stale["body"])
        self.assertEqual(body_of(self.write(mode="observe", stage="B", version=1))["version"], 2)
        self.assertEqual((self.row(APP_KEY)["mode"], self.row(APP_KEY)["stage"]), ("observe", "B"))

    def test_a_write_that_changes_nothing_writes_no_row(self):
        resp = self.write(mode="observe", version=0)  # what a repository with no row already has
        self.assertEqual((resp["statusCode"], body_of(resp)["version"]), (200, 0), resp["body"])
        self.assertEqual(self.transactions, [])
        self.assertIsNone(self.row(APP_KEY))
        self.write()
        self.assertEqual(body_of(self.write(version=1))["version"], 1)
        self.assertEqual(len(self.transactions), 1)

    def test_if_match_carries_the_version_too(self):
        resp = API.write_scope_mode(L._HOST, event({"repo": APP, "mode": "off", "stage": "A"}, if_match=0), HUMAN)
        self.assertEqual(resp["statusCode"], 200, resp["body"])

    def test_the_star_row(self):
        resp = self.write(repo="*")
        self.assertEqual((resp["statusCode"], body_of(resp)["repo"]), (200, "*"), resp["body"])
        self.assertEqual(self.row("ownership-mode#*")["mode"], "enforce")

    def test_bad_requests_write_nothing(self):
        cases = (
            (self.write(version=None), 428, None),
            (self.write(mode="on"), 400, "SCOPE_MODE_INVALID"),
            (self.write(mode=None), 400, "SCOPE_MODE_INVALID"),
            (self.write(stage="C"), 400, "SCOPE_MODE_INVALID"),
            (self.write(repo=""), 400, None),
            (self.write(repo="acme/other"), 422, "CLAIM_REPO_UNKNOWN"),
            (self.write(version="x"), 400, None),
            (API.write_scope_mode(L._HOST, {"body": "{", "headers": {}}, HUMAN), 400, None),
            (API.write_scope_mode(L._HOST, {"body": "[]", "headers": {}}, HUMAN), 400, None),
        )
        for resp, status, code in cases:
            self.assertEqual(resp["statusCode"], status, resp["body"])
            if code:
                self.assertEqual(code_of(resp), code, resp["body"])
        self.assertEqual(self.transactions, [])

    def test_a_write_in_between_answers_412_and_keeps_the_other_row(self):
        other = {"component_id": APP_KEY, "record_kind": "scope_mode", "repo": APP, "mode": "off",
                 "stage": "A", "version": 1}
        self.before_transaction.append(lambda: self.put(L.COMPONENTS_TABLE, other))
        resp = self.write()
        self.assertEqual(resp["statusCode"], 412, resp["body"])
        self.assertEqual(self.row(APP_KEY)["mode"], "off")

    def test_the_route_is_not_taken_for_a_component_id(self):
        request = {
            "requestContext": {"http": {"method": "PATCH"}}, "rawPath": ROUTE, "headers": {},
            "body": json.dumps({"repo": APP, "mode": "enforce", "stage": "A", "expected_version": 0}),
        }
        with mock.patch.object(L, "_authenticate", return_value=(HUMAN, None)):
            resp = L.lambda_handler(request, None)
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        self.assertEqual(body_of(resp)["mode"], "enforce")
        with mock.patch.object(L, "_authenticate", return_value=(AGENT, None)):
            resp = L.lambda_handler(request, None)
        self.assertEqual(resp["statusCode"], 403, resp["body"])


class ModeReadTests(ScopeModeBase):
    def ownership(self, repo=APP, **params):
        resp = self.read(kind="ownership", repo=repo, **params)
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        return body_of(resp)

    def test_the_component_list_never_shows_a_mode_row(self):
        self.write()
        self.write(repo="*")
        self.assertEqual(len(self.rows()), 4)  # component, manifest, two modes
        for params in ({}, {"project_id": "enceladus"}, {"status": "active"}):
            listed = body_of(self.read(**params))["components"]
            self.assertEqual([c["component_id"] for c in listed], ["comp-api"], params)
        self.assertEqual(body_of(self.read(kind="proposal"))["proposals"], [])
        self.assertEqual([r["component_id"] for r in L._scan_component_registry_claims()], ["comp-api"])

    def test_the_ownership_read_gives_the_mode(self):
        self.assertEqual(self.ownership()["scope_mode"], {"mode": "observe", "stage": "A", "version": 0})
        self.write(stage="B")
        whole = self.ownership(repo="ACME/APP")
        self.assertEqual(whole["scope_mode"], {"mode": "enforce", "stage": "B", "version": 1})
        owners = self.ownership(paths=json.dumps(["api/x.py"]))
        self.assertEqual(owners["scope_mode"], whole["scope_mode"])
        self.assertEqual(owners["owners"][0]["component_id"], "comp-api")  # every earlier field stays
        self.assertEqual(self.ownership(repo=KIT)["scope_mode"]["mode"], "observe")

    def test_the_star_row_is_not_a_repositorys_mode(self):
        self.write(repo="*")
        self.assertEqual(self.ownership()["scope_mode"]["mode"], "observe")

    def test_a_row_with_an_unknown_value_reads_as_observe(self):
        for bad in ({"mode": "refuse", "stage": "A"}, {"mode": "enforce", "stage": "Z"},
                    {"mode": "enforce", "stage": "A", "version": "x"}):
            self.put(L.COMPONENTS_TABLE, {"component_id": APP_KEY, "record_kind": "scope_mode", **bad})
            self.assertEqual(self.ownership()["scope_mode"], {"mode": "observe", "stage": "A", "version": 0}, bad)

    def test_an_unreadable_mode_row_reads_as_observe_and_the_read_answers(self):
        self.write()
        real = self.ddb.get_item

        def get_item(**kwargs):
            key = (kwargs.get("Key") or {}).get("component_id", {}).get("S", "")
            if key.startswith("ownership-mode#"):
                raise RuntimeError("boom")
            return real(**kwargs)

        with mock.patch.object(self.ddb, "get_item", get_item), self.assertLogs(level="WARNING") as logs:
            answer = self.ownership()
        self.assertEqual(answer["scope_mode"]["mode"], "observe")
        self.assertEqual(answer["claims"], [{"claim": f"{APP}:api/**", "component_id": "comp-api"}])
        self.assertTrue(any("[SCOPE] error=" in m for m in logs.output))

    def test_a_writer_never_takes_a_failed_read_for_a_missing_row(self):
        with mock.patch.object(store, "read_scope_mode", side_effect=RuntimeError("boom")):
            resp = self.write()
        self.assertEqual(resp["statusCode"], 500, resp["body"])
        self.assertEqual(self.transactions, [])


class SwitchCardReadTests(ScopeModeBase):
    """GET ?kind=scope (ENC-TSK-U28-0G): everything io's switch card shows, in one read."""

    def settings(self):
        resp = self.read(kind="scope")
        self.assertEqual(resp["statusCode"], 200, resp["body"])
        return {r["repo"]: r for r in body_of(resp)["repos"]}

    def share(self, version, *paths, repo=APP):
        body = {"repo": repo, "entries": [{"path": p, "rule": "CI forces it"} for p in paths],
                "expected_version": version}
        return API.write_companion_list(L._HOST, event(body), HUMAN)

    def test_every_repository_is_listed_before_anything_was_set(self):
        repos = body_of(self.read(kind="scope"))["repos"]
        self.assertEqual([r["repo"] for r in repos], ["*", APP, KIT, PRIVATE])
        for r in repos:
            self.assertEqual({k: r[k] for k in ("mode", "stage", "version", "companions", "companions_version")},
                             {"mode": "observe", "stage": "A", "version": 0, "companions": [],
                              "companions_version": 0}, r["repo"])

    def test_it_shows_what_is_stored_and_the_versions_a_write_accepts(self):
        self.write(stage="B")
        self.write(repo="*", mode="off")
        self.assertEqual(self.share(0, "README.md")["statusCode"], 200)
        got = self.settings()
        self.assertEqual((got[APP]["mode"], got[APP]["stage"], got[APP]["version"]), ("enforce", "B", 1))
        self.assertTrue(got[APP]["updated_at"].endswith("Z"))
        self.assertEqual(got[APP]["companions"], [{"path": "README.md", "rule": "CI forces it"}])
        self.assertEqual((got["*"]["mode"], got[KIT]["mode"]), ("off", "observe"))
        self.assertEqual(self.write(mode="observe", version=got[APP]["version"])["statusCode"], 200)
        self.assertEqual(self.share(got[APP]["companions_version"], "README.md", "tools/a.py")["statusCode"], 200)
        # A list alone, without a mode row, is still observe with version 0.
        self.assertEqual(self.share(0, "package.json", repo=KIT)["statusCode"], 200)
        kit = self.settings()[KIT]
        self.assertEqual((kit["mode"], kit["version"], kit["companions_version"]), ("observe", 0, 1))

    def test_who_set_it_is_not_given_to_every_reader(self):
        self.write()
        self.share(0, "README.md")
        self.assertNotIn(HUMAN["email"], self.read(kind="scope")["body"])

    def test_a_row_with_an_unknown_value_can_still_be_written_over(self):
        self.put(L.COMPONENTS_TABLE, {"component_id": APP_KEY, "record_kind": "scope_mode", "repo": APP,
                                      "mode": "refuse", "stage": "A", "version": 4})
        row = self.settings()[APP]
        self.assertEqual((row["mode"], row["version"]), ("observe", 4))
        self.assertEqual(self.write(version=row["version"])["statusCode"], 200)

    def test_a_stored_row_of_a_repository_that_left_the_registry_is_still_shown(self):
        self.put(L.COMPONENTS_TABLE, {"component_id": "ownership-mode#acme/gone", "record_kind": "scope_mode",
                                      "repo": "Acme/Gone", "mode": "enforce", "stage": "A", "version": 2})
        self.assertEqual(self.settings()["Acme/Gone"]["mode"], "enforce")

    def test_a_failed_read_is_an_error_and_never_observe(self):
        self.write()
        with mock.patch.object(self.ddb, "scan", side_effect=RuntimeError("boom")):
            resp = self.read(kind="scope")
        self.assertGreaterEqual(resp["statusCode"], 500, resp["body"])
        self.assertNotIn("repos", body_of(resp))
        with mock.patch.object(store, "load_scope_settings", side_effect=RuntimeError("boom")):
            resp = self.read(kind="scope")
        self.assertEqual(resp["statusCode"], 500, resp["body"])

    def test_reading_writes_nothing(self):
        self.settings()
        self.assertEqual(self.transactions, [])


if __name__ == "__main__":
    unittest.main()
