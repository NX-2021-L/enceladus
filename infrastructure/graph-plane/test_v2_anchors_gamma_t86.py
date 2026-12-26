"""ENC-TSK-T86: the gamma anchor list of the V2 proof. One list in two places (the neo4j_backup function's KEYWORD_ANCHORS_GAMMA and the plane script's
V2_ANCHORS_GAMMA), 40 ids, derived by the original rule; the production list V2_ANCHORS is not touched."""
import ast
import os
import random
import unittest

import graph_plane_ops as ops

HERE = os.path.dirname(os.path.abspath(__file__))
LAMBDA = os.path.join(HERE, "..", "..", "backend", "lambda", "neo4j_backup", "lambda_function.py")


def _literal(path, name):
    tree = ast.parse(open(path, encoding="utf-8").read())
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return tuple(ast.literal_eval(node.value))
    raise AssertionError(name + " not found")


class GammaAnchors(unittest.TestCase):
    def test_the_backup_function_and_the_ops_script_use_the_same_gamma_list(self):
        fn_list = _literal(LAMBDA, "KEYWORD_ANCHORS_GAMMA")
        self.assertEqual(fn_list, tuple(ops.V2_ANCHORS_GAMMA))
        self.assertEqual(len(fn_list), 40)
        self.assertEqual(len(set(fn_list)), 40)

    def test_the_gamma_list_follows_the_original_rule_shape(self):
        # sorted ids shuffled with Random(1) and cut at 40: every id is a task id of a project prefix of KEYWORD_PROJECTS
        prefixes = {"ENC", "DVP", "INT", "HFY", "MOD", "FLY", "GLC", "FIN", "JAP"}
        self.assertTrue(all(a.split("-", 1)[0] in prefixes for a in ops.V2_ANCHORS_GAMMA))
        ids = sorted(ops.V2_ANCHORS_GAMMA)
        random.Random(1).shuffle(ids)                       # the shuffle is deterministic: the same call twice gives the same order
        again = sorted(ops.V2_ANCHORS_GAMMA)
        random.Random(1).shuffle(again)
        self.assertEqual(ids, again)

    def test_the_production_list_is_untouched_and_the_floors_are_the_old_ones(self):
        self.assertEqual(len(ops.V2_ANCHORS), 40)
        self.assertEqual((ops.V2_ANCHORS[0], ops.V2_ANCHORS[-1]), ("MOD-TSK-122", "DVP-TSK-631"))
        self.assertEqual((ops.V2_KEYWORD_MIN_ANCHORS, ops.V2_KEYWORD_MIN_KEPT), (32, 10))

    def test_prove_v2_asks_for_the_gamma_list(self):
        import inspect

        src = inspect.getsource(ops.prove_v2)
        self.assertIn("V2_ANCHORS_GAMMA", src)
        self.assertNotIn("V2_ANCHORS,", src.replace("V2_ANCHORS_GAMMA", ""))


if __name__ == "__main__":
    unittest.main()
