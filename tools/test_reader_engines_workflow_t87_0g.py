"""ENC-TSK-T87-0G: the compute workflow reads infrastructure/graph-plane/reader-engines.gamma.yaml for gamma only, passes all four reader
parameters on every deploy, and refuses what the contract gate refuses. The test runs the REAL shell block of the workflow."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "cloudformation-compute-stack-deploy.yml"
START = "# ENC-TSK-T87-0G: one reader moves"
END = "aws cloudformation deploy"
FIVE = ("graph_query_api", "graph_health_metrics", "prod_health_monitor", "neo4j_backup")


def block() -> str:
    text = WORKFLOW.read_text()
    i = text.index(START)
    i = text.rindex("\n", 0, i) + 1
    j = text.index(END, i)
    return text[i:j]


def run(file_text, suffix, stage="dual-write", graph="enceladus"):
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "infrastructure" / "graph-plane").mkdir(parents=True)
        if file_text is not None:
            (d / "infrastructure" / "graph-plane" / "reader-engines.gamma.yaml").write_text(file_text)
        script = ("set -euo pipefail\n" + f'ENVIRONMENT_SUFFIX="{suffix}"\nGRAPH_ENGINE_STAGE="{stage}"\nGRAPH_DUAL_WRITE_GRAPH="{graph}"\n' + block() +
                  '\necho "Q=${READER_GRAPH_QUERY_API}|H=${READER_GRAPH_HEALTH_METRICS}|P=${READER_PROD_HEALTH_MONITOR}|B=${READER_NEO4J_BACKUP}"\n')
        r = subprocess.run(["bash", "-c", script], cwd=d, capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
        return r.returncode, r.stdout.strip(), r.stdout + r.stderr


def file_with(**kw):
    vals = {k: "" for k in FIVE}
    vals.update(kw)
    return "# comment\n" + "".join(f'{k}: "{v}"\n' for k, v in vals.items())


class ReaderFileTests(unittest.TestCase):
    def test_default_file_passes_four_empty_values(self):
        self.assertEqual(run(file_with(), "-gamma")[:2], (0, "Q=|H=|P=|B="))

    def test_a_flip_is_passed_for_that_reader_only(self):
        self.assertEqual(run(file_with(graph_query_api="falkordb"), "-gamma")[:2], (0, "Q=falkordb|H=|P=|B="))
        self.assertEqual(run(file_with(neo4j_backup="falkordb", prod_health_monitor="falkordb"), "-gamma", stage="falkordb")[:2],
                         (0, "Q=|H=|P=falkordb|B=falkordb"))

    def test_production_passes_empty_values_whatever_the_file_holds_and_even_without_it(self):
        self.assertEqual(run(file_with(graph_query_api="falkordb", neo4j_backup="falkordb"), "")[:2], (0, "Q=|H=|P=|B="))
        self.assertEqual(run(None, "")[:2], (0, "Q=|H=|P=|B="))

    def test_refusals(self):
        self.assertNotEqual(run(file_with(graph_query_api="falkordb"), "-gamma", stage="neo4j")[0], 0)   # a flip while the stage is neo4j
        self.assertNotEqual(run(file_with(graph_query_api="dual-write"), "-gamma")[0], 0)               # a value other than "" or falkordb
        self.assertNotEqual(run(file_with() + 'graph_query_api: "falkordb"\n', "-gamma")[0], 0)         # a reader named twice
        self.assertNotEqual(run("graph_query_api: \"\"\ngraph_health_metrics: \"\"\nprod_health_monitor: \"\"\n", "-gamma")[0], 0)  # one missing
        self.assertNotEqual(run(None, "-gamma")[0], 0)                                                  # no file on gamma
        self.assertNotEqual(run(file_with(prod_health_monitor="falkordb"), "-gamma", graph="")[0], 0)   # a flip without the graph key

    def test_a_refusal_says_why_on_stderr_and_a_line_that_does_not_match_is_refused(self):
        rc, out, both = run(file_with(graph_query_api="falkordb"), "-gamma", stage="neo4j")
        self.assertNotEqual(rc, 0)
        self.assertIn("flips graph_query_api while envs/gamma.yaml graph_engine_stage is neo4j", both)
        for bad in ('graph_query_api: "falkordb_x"\n', 'graph_query_api: falkordb_x\n', 'graph_query_api: "falkor"\n'):
            text = bad + "".join(f'{k}: ""\n' for k in FIVE[1:])
            rc, out, both = run(text, "-gamma")
            self.assertNotEqual(rc, 0, bad)
            self.assertIn("graph_query_api is not empty or falkordb", both, bad)
        rc, out, both = run(file_with(graph_query_api="dual-write"), "-gamma")
        self.assertIn("not empty or falkordb", both)
        rc, out, both = run(file_with() + 'graph_query_api: "falkordb"\n', "-gamma")
        self.assertIn("exactly once", both)

    def test_all_four_parameters_are_passed_to_the_deploy(self):
        text = WORKFLOW.read_text()
        for name, var in (("GraphQueryApiReadEngine", "READER_GRAPH_QUERY_API"), ("GraphHealthMetricsReadEngine", "READER_GRAPH_HEALTH_METRICS"),
                          ("ProdHealthMonitorReadEngine", "READER_PROD_HEALTH_MONITOR"), ("Neo4jBackupReadEngine", "READER_NEO4J_BACKUP")):
            self.assertIn(f'{name}="${{{var}}}"', text)

    def test_the_reader_file_is_not_a_push_path(self):
        text = WORKFLOW.read_text()
        head = text[: text.index("workflow_dispatch:")]
        self.assertNotIn("reader-engines", head)


if __name__ == "__main__":
    unittest.main()
