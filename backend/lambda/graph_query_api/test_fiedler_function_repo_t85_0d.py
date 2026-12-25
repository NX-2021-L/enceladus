"""ENC-TSK-T85-0D: the Fiedler comparison over the REAL second-engine class (graph_repo.FunctionReadRepository), with only
the invoke faked. The 05:31Z run on gamma failed because that class had no session()."""
import io
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (HERE, os.path.join(HERE, "..", "graph_sync"), os.path.join(HERE, "..", "shared_layer", "python")):
    sys.path.insert(0, _p)

import graph_health_metric as ghm  # noqa: E402
import graph_repo  # noqa: E402
import lambda_function as gqa  # noqa: E402

IDS = ["ENC-TSK-1", "ENC-TSK-2", "ENC-TSK-3", "ENC-TSK-4"]
EDGES = [(0, 1), (1, 2), (2, 3), (3, 0)]  # a 4-cycle: lambda2 = 2


class _Client:
    def __init__(self, reply=None, cap=None):
        self.calls, self.events, self.reply, self.cap = 0, [], reply, cap

    def invoke(self, **kwargs):
        self.calls += 1
        event = json.loads(kwargs["Payload"])
        self.events.append(event)
        if event["op"] == "health":
            body = {"config": {} if self.cap is None else {"RESULTSET_SIZE": self.cap}}
            return {"Payload": io.BytesIO(json.dumps(body).encode())}
        if self.reply is not None:
            return {"Payload": io.BytesIO(json.dumps(self.reply).encode())}
        text, params = event["cypher"], event["params"]
        near = {i: [IDS[b if a == n else a] for a, b in EDGES if n in (a, b)] for n, i in enumerate(IDS)}
        if "AS seed" in text:
            header, rows = ["seed", "d"], [[IDS[0], 2]]
        elif "AS nbr" in text:
            header, rows = ["nbr"], [[n] for i in params["frontier"] for n in near[i]]
        else:
            header, rows = ["s", "t"], [[IDS[a], IDS[b]] for a, b in EDGES]
        return {"Payload": io.BytesIO(json.dumps({"header": header, "rows": rows}).encode())}


class FunctionRepositoryComparisonTests(unittest.TestCase):
    def test_the_second_engine_is_read_through_the_real_class(self):
        client = _Client()
        secondary = graph_repo.FunctionReadRepository("fn", "enceladus", client=client)
        first = ghm.compute_fiedler_value(
            graph_repo.FunctionReadRepository("fn", "enceladus", client=_Client()), "enceladus",
            query_laplacian_fn=gqa._query_laplacian)
        out = ghm.compare_fiedler_on_secondary(first, secondary, "enceladus", query_laplacian_fn=gqa._query_laplacian)
        self.assertTrue(out["agree"], out)
        self.assertAlmostEqual(float(out["secondary"]), 2.0, places=9)
        self.assertGreaterEqual(out["seconds"], 0.0)
        self.assertGreater(client.calls, 2)

    def _compare(self, secondary):
        return ghm.compare_fiedler_on_secondary(
            {"ok": True, "lambda2": 2.0, "n": 4}, secondary, "enceladus", query_laplacian_fn=gqa._query_laplacian)

    def _repo(self, client, **kwargs):
        return graph_repo.FunctionReadRepository("fn", "enceladus", client=client, **kwargs)

    def test_a_used_up_budget_is_not_agreement(self):
        out = self._compare(self._repo(_Client(), budget_s=0.0))
        self.assertFalse(out["agree"])
        self.assertIn("SecondaryBudgetExceeded", out["reason"])

    def test_an_error_reply_raises(self):
        for reply, name in (({"error": "boom"}, "GraphFunctionError"),
                            ({"error": "reply_too_large", "bytes": 7_000_000}, "GraphReplyTooLarge")):
            out = self._compare(self._repo(_Client(reply=reply)))
            self.assertFalse(out["agree"])
            self.assertIn(name, out["reason"])
        with self.assertRaises(graph_repo.GraphReplyTooLarge) as ctx:
            self._repo(_Client(reply={"error": "reply_too_large"})).read("RETURN 1")
        self.assertIn("payload size exceeded", str(ctx.exception))  # the export halves its page on this text

    def test_a_reply_at_the_row_cap_raises(self):
        for cap, count in ((3, 3), (None, graph_repo.DEFAULT_RESULT_CAP)):
            client = _Client(reply={"header": ["v"], "rows": [[1]] * count}, cap=cap)
            with self.assertRaises(graph_repo.GraphResultCapReached):
                self._repo(client).read("MATCH (n) RETURN 1 AS v")
        below = _Client(reply={"header": ["v"], "rows": [[1]] * 2}, cap=3)
        self.assertEqual(len(self._repo(below).read("MATCH (n) RETURN 1 AS v")), 2)

    def test_a_write_is_refused_by_the_engine(self):
        client = _Client(reply={"error": "graph.RO_QUERY is to be executed only on read-only queries"})
        with self.assertRaises(graph_repo.GraphFunctionError):
            with self._repo(client).session() as session:
                session.run("CREATE (n)")
        self.assertIs(client.events[0]["read_only"], True)

    def test_only_the_session_reads_read_only(self):
        client = _Client(reply={"header": ["v"], "rows": [[1]]})
        repo = self._repo(client)
        repo.read("CALL db.labels() YIELD label RETURN label")
        repo.query_one("MATCH (n) RETURN count(n) AS v")
        with repo.session() as session:
            session.run("MATCH (n) RETURN n.record_id AS v", project_id="enceladus")
        self.assertEqual([e.get("read_only") for e in client.events], [None, None, True])
        self.assertEqual(client.events[-1]["params"], {"project_id": "enceladus"})

    def test_a_failure_names_its_type(self):
        def boom(*args, **kwargs):
            raise NotImplementedError

        out = ghm.compare_fiedler_on_secondary(
            {"ok": True, "lambda2": 1.0, "n": 4}, object(), "enceladus", query_laplacian_fn=boom)
        self.assertEqual(out["reason"], "comparison failed: NotImplementedError: ")


if __name__ == "__main__":
    unittest.main()
