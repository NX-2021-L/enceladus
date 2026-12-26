"""ENC-TSK-T87-1X: the compute template sets GRAPH_WALK_FIXED for the search function (graph_query_api) only where that reader is flipped to FalkorDB
(gamma), with no new parameter, and for no other function; the code default (off) is what production and every other plane keep."""
import os
import re
import unittest

TEMPLATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "infrastructure", "cloudformation", "02-compute.yaml")


def _text():
    with open(TEMPLATE, encoding="utf-8") as fh:
        return fh.read()


class WalkFixedSettingTests(unittest.TestCase):
    def test_it_is_set_once_in_the_search_function_under_the_reader_flip_condition(self):
        text = _text()
        lines = [i for i, l in enumerate(text.splitlines()) if re.match(r"\s+GRAPH_WALK_FIXED:", l)]
        self.assertEqual(len(lines), 1)
        line = text.splitlines()[lines[0]]
        self.assertIn('!If [ReadFlipGraphQueryApi, "on", !Ref "AWS::NoValue"]', line)
        start = text.index("\n  GraphQueryApiFunction:")
        block_end = re.search(r"\n  [A-Z][A-Za-z0-9]*:\n", text[start + 10:]).start() + start + 10
        self.assertTrue(start < text.index(line) < block_end, "GRAPH_WALK_FIXED is not inside GraphQueryApiFunction")

    def test_there_is_no_parameter_and_the_flip_condition_is_the_gamma_reader_flip(self):
        text = _text()
        self.assertNotIn("GraphWalkFixed", text)
        cond = text[text.index("  ReadFlipGraphQueryApi: !And"):]
        cond = cond[:cond.index("  ReadFlipGraphHealthMetrics")]
        self.assertIn('!Not [!Equals [!Ref EnvironmentSuffix, ""]]', cond)            # never production
        self.assertIn('!Equals [!Ref GraphQueryApiReadEngine, "falkordb"]', cond)    # only while this reader is on FalkorDB


if __name__ == "__main__":
    unittest.main()
