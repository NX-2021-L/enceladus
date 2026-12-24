"""Offline tests for elr_lib.profiles (ENC-TSK-P77, T-B4, FR-B4-10):
environment-profile selection by explicit name, env var, and default;
unknown-profile fail-fast; and the per-API base-URL override table.
"""

import io
import os
import unittest
from unittest.mock import patch

from elr_lib import config as elr_config
from elr_lib import profiles as elr_profiles


class GetEnvironmentProfileTests(unittest.TestCase):
    def test_default_is_prod_when_nothing_set(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop(elr_profiles.ENV_PROFILE_ENV_VAR, None)
            profile = elr_profiles.get_environment_profile()
        self.assertEqual(profile.name, "prod")
        self.assertEqual(profile.mcp_base_url, "https://mcp.jreese.net")
        self.assertEqual(profile.coordination_base_url, "https://enceladus.jreese.net/api/v1/coordination")

    def test_explicit_name_selects_gamma(self):
        profile = elr_profiles.get_environment_profile("gamma")
        self.assertEqual(profile.name, "gamma")
        self.assertEqual(profile.mcp_base_url, "https://mcp-gamma.jreese.net")
        self.assertEqual(profile.coordination_base_url, "https://enceladus-gamma.jreese.net/api/v1/coordination")

    def test_env_var_selects_when_no_explicit_name(self):
        with patch.dict(os.environ, {elr_profiles.ENV_PROFILE_ENV_VAR: "gamma"}):
            profile = elr_profiles.get_environment_profile(None)
        self.assertEqual(profile.name, "gamma")

    def test_explicit_name_wins_over_env_var(self):
        with patch.dict(os.environ, {elr_profiles.ENV_PROFILE_ENV_VAR: "gamma"}):
            profile = elr_profiles.get_environment_profile("prod")
        self.assertEqual(profile.name, "prod")

    def test_unknown_profile_fails_fast_listing_valid_names(self):
        with self.assertRaises(ValueError) as ctx:
            elr_profiles.get_environment_profile("staging")
        message = str(ctx.exception)
        self.assertIn("staging", message)
        self.assertIn("prod", message)
        self.assertIn("gamma", message)

    def test_unknown_env_var_value_fails_fast(self):
        with patch.dict(os.environ, {elr_profiles.ENV_PROFILE_ENV_VAR: "not-real"}):
            with self.assertRaises(ValueError):
                elr_profiles.get_environment_profile(None)

    def test_api_base_overrides_mirror_prod_table_on_gamma_host(self):
        gamma = elr_profiles.get_environment_profile("gamma")
        prod = elr_profiles.get_environment_profile("prod")
        for api in ("coordination", "document", "deploy", "changelog", "tracker", "checkout", "governance", "health", "github"):
            self.assertTrue(prod.api_base_overrides[api].startswith("https://enceladus.jreese.net/"))
            self.assertTrue(gamma.api_base_overrides[api].startswith("https://enceladus-gamma.jreese.net/"))
            # Same path suffix on both hosts.
            prod_suffix = prod.api_base_overrides[api].split("jreese.net", 1)[1]
            gamma_suffix = gamma.api_base_overrides[api].split("jreese.net", 1)[1]
            self.assertEqual(prod_suffix, gamma_suffix)

    def test_direct_hosts_per_profile_for_graph_query_and_document_direct(self):
        # ENC-TSK-Q51 (BRD NFR-3): prod stays on the direct API Gateway host
        # (Cloudflare returned intermittent 403s); gamma uses its own host.
        prod = elr_profiles.get_environment_profile("prod")
        gamma = elr_profiles.get_environment_profile("gamma")
        apigw = "https://8nkzqkmxqc.execute-api.us-west-2.amazonaws.com"
        self.assertEqual(prod.api_base_overrides["graph_query"], f"{apigw}/api/v1/tracker/graphsearch")
        self.assertEqual(prod.api_base_overrides["document_direct"], f"{apigw}/api/v1/documents")
        self.assertEqual(
            gamma.api_base_overrides["graph_query"], "https://enceladus-gamma.jreese.net/api/v1/tracker/graphsearch"
        )
        self.assertEqual(
            gamma.api_base_overrides["document_direct"], "https://enceladus-gamma.jreese.net/api/v1/documents"
        )
        # The ordinary document base (batch_get, doc_get, doc_patch) is untouched on prod.
        self.assertEqual(prod.api_base_overrides["document"], "https://enceladus.jreese.net/api/v1/documents")


class InternalProfileConfigEnvironmentThreadingTests(unittest.TestCase):
    """AC-1: config.py's INTERNAL base-URL table picks up environment
    profile overrides, but an explicit ENCELADUS_<API>_API_BASE always wins.
    """

    def test_default_prod_matches_pre_existing_hardcoded_defaults(self):
        # Byte-for-byte unchanged behavior for the default profile (AC-2:
        # "a single-profile run is unchanged apart from the new fields").
        with patch.dict(os.environ, {}, clear=False):
            for key in list(os.environ):
                if key.startswith("ENCELADUS_") or key == "CHECKOUT_SERVICE_API_BASE":
                    os.environ.pop(key, None)
            cfg = elr_config.InternalProfileConfig()
        self.assertEqual(cfg.base_url("tracker"), "https://enceladus.jreese.net/api/v1/tracker")
        self.assertEqual(cfg.base_url("document"), "https://enceladus.jreese.net/api/v1/documents")
        self.assertEqual(
            cfg.base_url("graph_query"),
            "https://8nkzqkmxqc.execute-api.us-west-2.amazonaws.com/api/v1/tracker/graphsearch",
        )

    def test_gamma_environment_profile_overrides_bases(self):
        gamma = elr_profiles.get_environment_profile("gamma")
        with patch.dict(os.environ, {}, clear=False):
            for key in list(os.environ):
                if key.startswith("ENCELADUS_") or key == "CHECKOUT_SERVICE_API_BASE":
                    os.environ.pop(key, None)
            cfg = elr_config.InternalProfileConfig(environment_profile=gamma)
        self.assertEqual(cfg.base_url("tracker"), "https://enceladus-gamma.jreese.net/api/v1/tracker")
        self.assertEqual(cfg.base_url("document"), "https://enceladus-gamma.jreese.net/api/v1/documents")
        self.assertEqual(cfg.environment_profile.name, "gamma")
        # ENC-TSK-Q51: graph_query and document_direct are mirrored to gamma too.
        self.assertEqual(cfg.base_url("graph_query"), "https://enceladus-gamma.jreese.net/api/v1/tracker/graphsearch")
        self.assertEqual(cfg.base_url("document_direct"), "https://enceladus-gamma.jreese.net/api/v1/documents")

    def test_explicit_graph_query_env_var_still_wins_on_every_profile(self):
        for name in ("prod", "gamma"):
            with self.subTest(profile=name):
                with patch.dict(os.environ, {"ENCELADUS_GRAPH_QUERY_API_BASE": "https://override.invalid/gq"}):
                    cfg = elr_config.InternalProfileConfig(environment_profile=elr_profiles.get_environment_profile(name))
                self.assertEqual(cfg.base_url("graph_query"), "https://override.invalid/gq")

    def test_document_direct_override_chain(self):
        prod = elr_profiles.get_environment_profile("prod")
        env = {k: v for k, v in os.environ.items() if not k.startswith("ENCELADUS_")}
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(
                elr_config.InternalProfileConfig(environment_profile=prod).base_url("document_direct"),
                "https://8nkzqkmxqc.execute-api.us-west-2.amazonaws.com/api/v1/documents",
            )
        with patch.dict(os.environ, {**env, "ENCELADUS_DOCUMENT_API_BASE": "https://double.invalid/docs"}, clear=True):
            cfg = elr_config.InternalProfileConfig(environment_profile=prod)
            self.assertEqual(cfg.base_url("document_direct"), "https://double.invalid/docs")
        with patch.dict(
            os.environ,
            {**env, "ENCELADUS_DOCUMENT_API_BASE": "https://double.invalid/docs", "ENCELADUS_DOCUMENT_DIRECT_API_BASE": "https://direct.invalid/d"},
            clear=True,
        ):
            self.assertEqual(elr_config.InternalProfileConfig(environment_profile=prod).base_url("document_direct"), "https://direct.invalid/d")

    def test_explicit_env_var_wins_over_environment_profile(self):
        gamma = elr_profiles.get_environment_profile("gamma")
        with patch.dict(os.environ, {"ENCELADUS_TRACKER_API_BASE": "https://override.invalid/tracker"}):
            cfg = elr_config.InternalProfileConfig(environment_profile=gamma)
        self.assertEqual(cfg.base_url("tracker"), "https://override.invalid/tracker")

    def test_get_profile_threads_environment_profile_name(self):
        with patch.dict(os.environ, {}, clear=False):
            for key in list(os.environ):
                if key.startswith("ENCELADUS_") or key == "CHECKOUT_SERVICE_API_BASE":
                    os.environ.pop(key, None)
            cfg = elr_config.get_profile("internal", environment_profile_name="gamma")
        self.assertEqual(cfg.base_url("tracker"), "https://enceladus-gamma.jreese.net/api/v1/tracker")

    def test_get_profile_rejects_unknown_environment_profile(self):
        with self.assertRaises(ValueError):
            elr_config.get_profile("internal", environment_profile_name="staging")

    def test_mcp_http_gateway_url_derives_from_environment_profile(self):
        gamma = elr_profiles.get_environment_profile("gamma")
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ENCELADUS_MCP_GATEWAY_URL", None)
            cfg = elr_config.McpHttpProfileConfig(environment_profile=gamma)
        self.assertEqual(cfg.gateway_url, "https://enceladus-gamma.jreese.net/api/v1/coordination/mcp")


if __name__ == "__main__":
    unittest.main()


class DeprecatedAliasTests(unittest.TestCase):
    """ENC-TSK-T84: the gamma profile's old name stays accepted for one release."""

    def test_old_gamma_name_resolves_to_gamma(self):
        self.assertEqual(elr_profiles.get_environment_profile("v4-gamma").name, "gamma")

    def test_old_name_from_the_environment_variable(self):
        with patch.dict(os.environ, {elr_profiles.ENV_PROFILE_ENV_VAR: "v4-gamma"}):
            self.assertEqual(elr_profiles.get_environment_profile().name, "gamma")

    def test_cli_choices_accept_the_old_name_but_validity_lists_only_the_new(self):
        self.assertIn("v4-gamma", elr_profiles.ACCEPTED_ENVIRONMENT_PROFILES)
        self.assertNotIn("v4-gamma", elr_profiles.VALID_ENVIRONMENT_PROFILES)

    def test_old_name_prints_one_notice_on_stderr(self):
        elr_profiles._NOTIFIED_ALIASES.clear()
        with patch("sys.stderr", new_callable=io.StringIO) as err, patch("sys.stdout", new_callable=io.StringIO) as out:
            elr_profiles.get_environment_profile("v4-gamma")
            elr_profiles.get_environment_profile("v4-gamma")
        self.assertEqual(err.getvalue().count("deprecated"), 1)
        self.assertEqual(out.getvalue(), "")

    def test_new_name_prints_no_notice(self):
        elr_profiles._NOTIFIED_ALIASES.clear()
        with patch("sys.stderr", new_callable=io.StringIO) as err:
            elr_profiles.get_environment_profile("gamma")
        self.assertEqual(err.getvalue(), "")

    def test_unknown_name_still_fails(self):
        with self.assertRaises(ValueError):
            elr_profiles.get_environment_profile("v9-nonsense")
