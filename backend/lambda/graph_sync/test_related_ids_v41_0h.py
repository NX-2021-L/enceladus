"""ENC-TSK-V41-0H / ENC-ISS-A55: a related-id field stored as text is read as a list of ids, never character by character."""
import unittest
from unittest.mock import patch

import lambda_function as lf
from test_write_path_v41_0f import _Graph

# the shape of a tracker row whose related ids were written as text: a JSON list inside a DynamoDB string
TEXT_LIST = '["ENC-ISS-1", "ENC-ISS-2"]'
FIELDS = ("related_task_ids", "related_issue_ids", "related_feature_ids")


class _Recording(_Graph):
    def __init__(self):
        super().__init__()
        self.ids = []

    def run(self, cypher, **kw):
        self.ids += [kw[k] for k in ("rid", "bid", "iid", "record_id") if isinstance(kw.get(k), str)]
        return super().run(cypher, **kw)


def _image(**fields):
    image = {"project_id": {"S": "enceladus"}, "record_id": {"S": "issue#ENC-ISS-63"}, "record_type": {"S": "issue"},
             "title": {"S": "t"}, "version_seq": {"N": "3"}}
    image.update(fields)
    return image


def _ids(value, field="related_issue_ids"):
    return lf._normalize_record_for_graph(lf._deser_image(_image(**{field: value})))[field]


class Parsing(unittest.TestCase):
    def test_text_forms_become_a_list_of_ids(self):
        for text in (TEXT_LIST, "['ENC-ISS-1', 'ENC-ISS-2']", "ENC-ISS-1,ENC-ISS-2", "ENC-ISS-1 ENC-ISS-2"):
            with self.subTest(text=text):
                self.assertEqual(["ENC-ISS-1", "ENC-ISS-2"], _ids({"S": text}))

    def test_a_stored_list_is_unchanged_and_child_ids_are_ids(self):
        ids = ["ENC-TSK-V41-0H", "ENC-FTR-76-A", "task#ENC-TSK-1", "DOC-20D6F7A91043"]
        self.assertEqual(ids, _ids({"L": [{"S": i} for i in ids]}, "related_task_ids"))

    def test_what_is_not_an_id_is_skipped_with_a_warning(self):
        for value in ({"S": "none"}, {"S": "[]x"}, {"N": "7"}, {"L": [{"S": "["}, {"S": '"'}]}):
            with self.subTest(value=value), self.assertLogs(lf.logger, "WARNING") as logs:
                self.assertEqual([], _ids(value))
                self.assertIn("related_issue_ids", "".join(logs.output))

    def test_an_empty_text_or_list_is_silent(self):
        for value in ({"S": ""}, {"S": "[]"}, {"L": []}):
            with self.subTest(value=value):
                self.assertEqual([], _ids(value))


@patch.object(lf, "compute_embedding_for_record", lambda record: None)  # no Bedrock call
@patch.object(lf, "_mark_source_projected", lambda image, vseq: None)  # no DynamoDB call
class Projection(unittest.TestCase):
    def test_no_single_character_node_id_reaches_the_graph(self):
        for field in FIELDS:
            with self.subTest(field=field):
                graph = _Recording()
                lf._process_record(graph, {"eventName": "MODIFY", "dynamodb": {"NewImage": _image(**{field: {"S": TEXT_LIST}})}})
                self.assertTrue({"ENC-ISS-63"} <= set(graph.ids))
                self.assertEqual([], [i for i in graph.ids if len(i) < 3])

    def test_the_placeholder_refs_of_a_text_field_are_the_ids(self):
        record = lf._normalize_record_for_graph(lf._deser_image(_image(related_issue_ids={"S": TEXT_LIST})))
        self.assertEqual({("Issue", "ENC-ISS-1"), ("Issue", "ENC-ISS-2")},
                         {tuple(r)[:2] for r in lf._collect_placeholder_target_refs(record)})


if __name__ == "__main__":
    unittest.main()
