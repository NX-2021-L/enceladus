"""ENC-TSK-V41-0F / ENC-ISS-A21: a write mirrored onto another record takes a new version_seq, so graph_sync does not skip it as stale."""
import unittest
from unittest import mock

import lambda_function as tm


class MirrorWrites(unittest.TestCase):
    def test_the_reverse_relation_write_is_sequenced(self):
        ddb = mock.MagicMock()
        with mock.patch.object(tm, "_get_ddb", return_value=ddb), \
                mock.patch.object(tm, "allocate_version_seq", return_value=4242), \
                mock.patch.object(tm, "_VERSION_SEQ_AVAILABLE", True):
            tm._apply_reverse_relation_edges("enceladus", "task", "ENC-TSK-1", "related_task_ids", [], ["ENC-TSK-2"])
        kw = ddb.update_item.call_args.kwargs
        self.assertIn("version_seq", kw["UpdateExpression"])
        self.assertIn({"N": "4242"}, list(kw["ExpressionAttributeValues"].values()))
        self.assertEqual(kw["UpdateExpression"].count("write_kind"), 1, kw["UpdateExpression"])

    def test_every_mirrored_write_uses_the_sequenced_clause(self):
        import inspect
        source = inspect.getsource(tm)
        for marker in ("list_append(if_not_exists(subtask_ids", "list_append(if_not_exists(#rel", "list_append(if_not_exists(#rf"):
            with self.subTest(marker=marker):
                start = source.index(marker)
                self.assertNotIn(":wk", source[start - 200:start + 120])

    def test_the_mirror_clause_stamps_write_kind_when_the_number_cannot_be_allocated(self):
        with mock.patch.object(tm, "_get_ddb"), mock.patch.object(tm, "_VERSION_SEQ_AVAILABLE", True), \
                mock.patch.object(tm, "allocate_version_seq", side_effect=RuntimeError("counter")):
            expr, vals = tm._mirror_version_seq_parts()
        self.assertIn("write_kind", expr)
        self.assertEqual(list(vals.values()), [{"S": "governed"}])


if __name__ == "__main__":
    unittest.main()
