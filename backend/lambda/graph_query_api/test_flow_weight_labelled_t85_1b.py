"""ENC-TSK-T85-1B: the stamped reinforcement statements find the source end by label and stay small enough for the engine."""
import ast
import os
import unittest

import falkordb_forms as ff
import flow_weight_refresh as fwr
import test_flow_weight_stamped_t85_0k as stamped

HERE = os.path.dirname(os.path.abspath(__file__))


def _id_prefix_to_label():
    with open(os.path.join(HERE, "..", "graph_sync", "lambda_function.py"), encoding="utf-8") as fh:
        for node in ast.walk(ast.parse(fh.read())):
            if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "ID_PREFIX_TO_LABEL" for t in node.targets):
                return ast.literal_eval(node.value)
    raise AssertionError("ID_PREFIX_TO_LABEL not found")


class Labels(unittest.TestCase):
    def test_every_entry_is_the_one_graph_sync_writes_with(self):
        source = _id_prefix_to_label()
        for prefix, label in ff.REINFORCEMENT_LABELS.items():
            self.assertEqual(source[prefix], label)

    def test_the_id_names_the_label(self):
        for record_id, label in (("ENC-TSK-T85-1B", "Task"), ("ENC-ISS-A34", "Issue"), ("ENC-FTR-062", "Feature"),
                                 ("ENC-PLN-006", "Plan"), ("ENC-LSN-029", "Lesson"), ("DOC-73FF5950DA61", "Document"),
                                 ("comp-graph-query-api", ""), ("ENC-SES-1KT", ""), ("enceladus", ""), ("", "")):
            self.assertEqual(ff.record_label(record_id), label, record_id)

    def test_labelled_texts(self):
        text = ff.reinforcement_stamped_cypher("Task")
        self.assertIn("MATCH (a:Task {record_id: row.src})-[r]->(b) WHERE b.record_id = row.dst", text)
        self.assertIn("coalesce(r.flow_cycle, '') <> $cycle", text)
        self.assertIn("(a:Plan {record_id: row.src})-[r:BELONGS_TO]->(p:Project {project_id: row.dst})",
                      ff.belongs_to_stamped_cypher("Plan"))
        self.assertEqual(ff.reinforcement_stamped_cypher(""), ff.REINFORCEMENT_STAMPED_CYPHER)
        self.assertEqual(ff.belongs_to_stamped_cypher(""), ff.BELONGS_TO_STAMPED_CYPHER)

    def test_a_label_outside_the_list_is_refused(self):
        for build in (ff.reinforcement_stamped_cypher, ff.belongs_to_stamped_cypher):
            with self.assertRaises(ValueError):
                build("Task) DETACH DELETE (x")


class Statements(unittest.TestCase):
    def _run(self, ids):
        calls = []
        original = fwr._write

        def record(driver, session, cypher, **params):
            calls.append((cypher, [r["src"] for r in params["rows"]]))

        fwr._write = record
        try:
            with self.assertLogs(level="INFO") as logs:
                fwr._apply_reinforcement_stamped(stamped._repo(stamped.MiniGraph({}), "falkordb"), {i: 1 for i in ids}, list(ids), 0.1, 0.05, 500, "c1")
        finally:
            fwr._write = original
        return calls, "\n".join(logs.output)

    def test_one_text_per_label_and_small_unlabelled_statements(self):
        ids = [f"ENC-TSK-{n}|RELATED_TO|ENC-ISS-1" for n in range(101)]
        ids += [f"comp-{n}|RELATED_TO|ENC-ISS-1" for n in range(26)]
        ids += ["ENC-PLN-1|BELONGS_TO|enceladus"]
        calls, log = self._run(ids)
        self.assertEqual(sorted(len(rows) for _, rows in calls), [1, 1, 1, 25, 100])
        for cypher, rows in calls:
            label = ff.record_label(rows[0])
            self.assertEqual({ff.record_label(r) for r in rows}, {label})
            build = ff.belongs_to_stamped_cypher if "BELONGS_TO" in cypher else ff.reinforcement_stamped_cypher
            self.assertEqual(cypher, build(label))
        self.assertIn("belongs_to_rows=1 ", log)
        self.assertIn("statements=5 rows_by_label=Plan:1,Task:101,none:26", log)


if __name__ == "__main__":
    unittest.main()
