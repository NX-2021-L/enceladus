"""ENC-TSK-T85-0K: on an engine without GDS the answer says the GDS arms were skipped; with Neo4j nothing in the answer changes."""
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import graph_repo as _gr  # noqa: E402
import lambda_function as lf  # noqa: E402


class _Driver:
    pass


class GdsSkipTests(unittest.TestCase):
    def _repo(self, engine):
        repo = MagicMock()
        if engine == "neo4j":
            repo.require_gds.return_value = None
        else:
            repo.require_gds.side_effect = _gr.UnsupportedOnEngine("no gds")
        return repo

    def test_neo4j_has_no_skip_reason(self):
        with patch.object(lf._graph_repo, "as_repository", return_value=self._repo("neo4j")):
            self.assertIsNone(lf._gds_skipped_on_engine(_Driver()))

    def test_another_engine_names_the_reason(self):
        with patch.object(lf._graph_repo, "as_repository", return_value=self._repo("falkordb")):
            self.assertEqual(lf._gds_skipped_on_engine(_Driver()), "skipped: gds_unsupported_on_engine")

    def test_health_mode_gets_its_own_reason_only_off_neo4j(self):
        mode = {"mode": "cypher_fallback", "reason": "gds_plugin_absent", "gds_plugin_present": False}
        with patch.object(lf._graph_repo, "as_repository", return_value=self._repo("falkordb")):
            self.assertEqual(lf._graph_operating_mode_for_engine(_Driver(), mode)["reason"], "gds_unsupported_on_engine")
            self.assertEqual(lf._graph_operating_mode_for_engine(_Driver(), {"mode": "inproc_ppr", "reason": "projection_cache"})["reason"],
                             "projection_cache")
        with patch.object(lf._graph_repo, "as_repository", return_value=self._repo("neo4j")):
            self.assertEqual(lf._graph_operating_mode_for_engine(_Driver(), mode), mode)

    def test_no_gds_statement_is_sent_to_an_engine_without_gds(self):
        repo = self._repo("falkordb")
        with patch.object(lf._graph_repo, "as_repository", return_value=repo):
            self.assertFalse(lf._check_gds_available(_Driver()))
            self.assertEqual(lf._hybrid_graph_ranks_gds_warm(_Driver(), "p", "a", 5), [])
            self.assertEqual(lf._refresh_standing_projection(_Driver(), "p")["reason"] in ("UNSUPPORTED_ON_ENGINE", "GDS_STANDING_PROJECTION_PREFIX unset", "GDS_HARD_DISABLED"), True)
        repo.session.assert_not_called()


if __name__ == "__main__":
    unittest.main()
