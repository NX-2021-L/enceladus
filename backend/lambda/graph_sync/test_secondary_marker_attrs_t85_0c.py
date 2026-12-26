"""ENC-TSK-T85-0C: the secondary marker's attribute names are projection-only in every stream reader that has no
write_kind event-source filter (governance_audit, convergence_telemetry, opensearch_indexer), held to graph_sync's set
the way the W1.3 test holds the stamps."""
import ast
import os
import unittest

LAMBDAS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
NAMES = ("secondary_projection_status", "secondary_projected_version_seq", "t_secondary_projected",
         "secondary_projection_error")


def _set(fn):
    with open(os.path.join(LAMBDAS, fn, "lambda_function.py"), encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "PROJECTION_ONLY_ATTRS" for t in node.targets):
            return {n.value for n in ast.walk(node.value) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    raise AssertionError(f"{fn}: PROJECTION_ONLY_ATTRS not found")


class SecondaryMarkerNamesTests(unittest.TestCase):
    def test_graph_sync_lists_the_four_names(self):
        self.assertTrue(set(NAMES) <= _set("graph_sync"))

    def test_the_readers_without_a_write_kind_filter_hold_every_secondary_name_graph_sync_has(self):
        gs = {n for n in _set("graph_sync") if n.startswith("secondary_") or n.startswith("t_secondary_")}
        self.assertEqual(gs, set(NAMES))
        for fn in ("governance_audit", "convergence_telemetry", "opensearch_indexer"):
            self.assertTrue(gs <= _set(fn), f"{fn} is missing {sorted(gs - _set(fn))}")

    def test_the_other_two_publishers_are_shielded_by_their_event_source_filter(self):
        # feed_publisher and appsync_feed_publisher drop write_kind=marker at the mapping (02-compute.yaml,
        # 06-appsync-events.yaml); if a filter is ever removed, their set must list the names as well.
        root = os.path.join(LAMBDAS, "..", "..", "infrastructure", "cloudformation")
        for fname in ("02-compute.yaml", "06-appsync-events.yaml"):
            with open(os.path.join(root, fname), encoding="utf-8") as fh:
                self.assertIn('"write_kind":{"S":[{"anything-but":["marker"]}]}', fh.read(), fname)


if __name__ == "__main__":
    unittest.main()
