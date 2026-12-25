"""ENC-TSK-T85-0K: flow-weight writes that FalkorDB accepts, repeat-safe, and replayed to the second engine at dual-write.

The in-memory graph below interprets exactly the stamped statements (matched by their text constants from falkordb_forms), so a
test can run a cycle twice and see that the second run changes nothing.
"""
from __future__ import annotations

import datetime as dt
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "graph_sync"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import falkordb_forms as ff  # noqa: E402
import flow_weight_refresh as fwr  # noqa: E402
import graph_repo as gr  # noqa: E402
import lambda_function as lf  # noqa: E402

T = lambda s: dt.datetime(2026, 12, 24, 0, 0, 0, tzinfo=dt.timezone.utc) + dt.timedelta(seconds=s)  # noqa: E731


class _Counters:
    def __init__(self, n):
        self.properties_set = n


class _Summary:
    def __init__(self, n=0):
        self.counters = _Counters(n)

    def consume(self):
        return self


class _Rows(list):
    def single(self):
        return self[0] if self else None

    def consume(self):
        return _Summary()


class MiniGraph:
    """Edges keyed (src, type, dst) -> {"w", "cycle"}; one marker node. Interprets only the flow-weight statements."""

    def __init__(self, edges, engine="falkordb"):
        self.edges = {k: dict(v) for k, v in edges.items()}
        self.meta = {}
        self.statements = []  # (text, params) every statement received
        self.fail_on = None   # substring: raise before applying
        self.engine = engine

    def run(self, q, params=None, **kw):
        p = dict(params or {})
        p.update(kw)
        self.statements.append((q, p))
        if self.fail_on and self.fail_on in q:
            raise RuntimeError("injected")
        belongs = [lb for lb in ff.LABEL_BY_ID_CODE.values() if q == ff.belongs_to_stamped_cypher(lb)]
        if q == ff.REINFORCEMENT_STAMPED_CYPHER or belongs:
            n = 0
            for row in p["rows"]:
                if belongs:
                    row = dict(row, rtype="BELONGS_TO") if ff.record_label(row["src"]) == belongs[0] else dict(row, rtype="")
                elif row["rtype"] == "BELONGS_TO":
                    continue  # the unlabelled statement matches both ends on record_id; a Project has none
                e = self.edges.get((row["src"], row["rtype"], row["dst"]))
                if e is None or e.get("cycle", "") == p["cycle"]:
                    continue
                w = e.get("w", p["default"])
                e["w"] = w + p["delta"] * row["flow"] - p["mu"] * w
                e["cycle"] = p["cycle"]
                n += 2
            return _Summary(n)
        if "MATCH (s)-[r:" in q and "flow_cycle" in q:
            et = q.split("[r:")[1].split("]")[0]
            n = 0
            for (s, t, d), e in self.edges.items():
                if t != et or e.get("cycle", "") == p["cycle"]:
                    continue
                e["w"] = e.get("w", p["default"]) * (1 - p["mu"])
                e["cycle"] = p["cycle"]
                n += 2
            return _Summary(n)
        if "pending_cycle_epoch_ms = $pending_ms" in q:
            self.meta["pending"] = p["pending_ms"]
            return _Summary()
        if "last_watermark_epoch_ms = $epoch_ms" in q:
            self.meta["wm"] = p["epoch_ms"]
            return _Summary()
        if "RETURN m.pending_cycle_epoch_ms" in q:
            return _Rows([{"pending": self.meta["pending"]}] if "pending" in self.meta else [])
        if "RETURN m.last_watermark_epoch_ms" in q:
            return _Rows([{"wm": self.meta["wm"]}] if "wm" in self.meta else [])
        if "elementId(r) IN $ids" in q:
            return _Rows([{"id": i, "src": s, "rtype": t, "dst": d}
                          for i, (s, t, d) in self.element_ids.items() if i in p["ids"]])
        raise AssertionError("unexpected statement: " + q)

    element_ids = {}


class _Session:
    def __init__(self, g, with_tx):
        self.g = g
        self._with_tx = with_tx

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def run(self, q, params=None, **kw):
        return self.g.run(q, params, **kw)

    def execute_write(self, fn):
        if not self._with_tx:
            raise AttributeError("execute_write")
        return fn(self)


def _repo(g, engine, sink=None, with_tx=False):
    class _R(gr.GraphRepository):
        engine_name = engine

        def session(self, **kw):
            return _Session(g, with_tx)

    r = _R()
    if sink is not None:
        r._sink = sink
    return r


E = {("A", "RELATED_TO", "B"): {"w": 1.0}, ("B", "CHILD_OF", "C"): {"w": 2.0}, ("C", "RELATED_TO", "A"): {"w": 1.0}}


class StampedForms(unittest.TestCase):
    def test_texts_have_the_guard_and_no_engine_specific_part(self):
        for q in (ff.REINFORCEMENT_STAMPED_CYPHER, ff.decay_stamped_cypher("RELATED_TO")):
            self.assertIn("coalesce(r.flow_cycle, '') <> $cycle", q)
            self.assertIn("r.flow_cycle = $cycle", q)
            for bad in ("elementId", "datetime(", "$touched"):
                self.assertNotIn(bad, q)

    def test_replay_dialect_leaves_them_unchanged(self):
        for q in (ff.REINFORCEMENT_STAMPED_CYPHER, ff.decay_stamped_cypher("CHILD_OF"), ff.WATERMARK_FALKORDB_SET):
            self.assertEqual(gr.to_secondary_dialect(q), q)


class RepeatSafety(unittest.TestCase):
    def _cycle(self, repo, flow, cycle):
        touched = fwr._apply_reinforcement(repo, flow, 0.2, 0.2, cycle=cycle)
        ok = fwr._apply_decay(repo, touched, 0.2, ["RELATED_TO", "CHILD_OF"], cycle=cycle)
        return touched, ok

    def test_same_cycle_twice_equals_once_on_falkordb(self):
        g = MiniGraph(E)
        repo = _repo(g, "falkordb")
        flow = {"A|RELATED_TO|B": 3}
        self._cycle(repo, flow, "c1")
        once = repr(sorted(g.edges.items()))
        self._cycle(repo, flow, "c1")
        self.assertEqual(repr(sorted(g.edges.items())), once)

    def test_values_follow_the_formula(self):
        g = MiniGraph(E)
        repo = _repo(g, "falkordb")
        self._cycle(repo, {"A|RELATED_TO|B": 3}, "c1")
        self.assertAlmostEqual(g.edges[("A", "RELATED_TO", "B")]["w"], 1.0 + 0.2 * 3 - 0.2 * 1.0)  # reinforced once, not decayed
        self.assertAlmostEqual(g.edges[("B", "CHILD_OF", "C")]["w"], 2.0 * 0.8)                    # decayed once
        self.assertAlmostEqual(g.edges[("C", "RELATED_TO", "A")]["w"], 0.8)

    def test_a_new_cycle_applies_again(self):
        g = MiniGraph(E)
        repo = _repo(g, "falkordb")
        self._cycle(repo, {}, "c1")
        self._cycle(repo, {}, "c2")
        self.assertAlmostEqual(g.edges[("B", "CHILD_OF", "C")]["w"], 2.0 * 0.8 * 0.8)

    def test_decay_is_one_statement_per_edge_type(self):
        g = MiniGraph(E)
        repo = _repo(g, "falkordb")
        fwr._apply_decay(repo, [], 0.2, ["RELATED_TO", "CHILD_OF"], cycle="c1")
        self.assertEqual(len(g.statements), 2)
        self.assertTrue(all(p["cycle"] == "c1" and "touched" not in p for _, p in g.statements))

    def test_failed_reinforcement_returns_none_and_decay_is_not_run_by_the_cycle(self):
        g = MiniGraph(E)
        g.fail_on = "UNWIND $rows"
        repo = _repo(g, "falkordb")
        self.assertIsNone(fwr._apply_reinforcement(repo, {"A|RELATED_TO|B": 3}, 0.2, 0.2, cycle="c1"))
        # (run_refresh stops there; see CycleReplay)

    def test_plain_neo4j_keeps_the_pre_seam_statements(self):
        g = MiniGraph(E, engine="neo4j")
        repo = _repo(g, "neo4j")
        self.assertFalse(fwr._stamped(repo))


class DualWrite(unittest.TestCase):
    def test_primary_goes_through_execute_write_and_resolves_element_ids(self):
        g = MiniGraph(E, engine="neo4j")
        g.element_ids = {"4:x:1": ("A", "RELATED_TO", "B")}
        repo = _repo(g, "neo4j", sink=lambda st, dl=None: None, with_tx=True)
        used = []
        orig = _Session.execute_write

        def spy(self, fn):
            used.append(1)
            return orig(self, fn)

        with mock.patch.object(_Session, "execute_write", spy):
            out = fwr._apply_reinforcement(repo, {"4:x:1": 2, "B|CHILD_OF|C": 1}, 0.2, 0.2, cycle="c9")
        self.assertEqual(set(out), {"4:x:1", "B|CHILD_OF|C"})
        self.assertTrue(used)
        self.assertEqual(g.edges[("A", "RELATED_TO", "B")]["cycle"], "c9")
        self.assertEqual(g.edges[("B", "CHILD_OF", "C")]["cycle"], "c9")
        self.assertTrue(all("elementId" not in q for q, _ in g.statements if "UNWIND $rows" in q))

    def test_element_id_telemetry_on_another_engine_is_skipped_not_guessed(self):
        g = MiniGraph(E)
        repo = _repo(g, "falkordb")
        fwr._apply_reinforcement(repo, {"4:x:1": 2, "A|RELATED_TO|B": 1}, 0.2, 0.2, cycle="c9")
        rows = [p["rows"] for q, p in g.statements if "UNWIND $rows" in q][0]
        self.assertEqual([r["src"] for r in rows], ["A"])

    def test_two_ids_for_one_edge_add_their_flow(self):
        g = MiniGraph(E, engine="neo4j")
        g.element_ids = {"4:x:1": ("A", "RELATED_TO", "B")}
        repo = _repo(g, "neo4j", sink=lambda st, dl=None: None, with_tx=True)
        fwr._apply_reinforcement(repo, {"4:x:1": 2, "A|RELATED_TO|B": 1}, 0.2, 0.2, cycle="c9")
        rows = [p["rows"] for q, p in g.statements if "UNWIND $rows" in q][0]
        self.assertEqual(rows, [{"src": "A", "rtype": "RELATED_TO", "dst": "B", "flow": 3}])

    def test_the_real_dual_write_repository_replays_each_write_on_the_secondary(self):
        sent = []
        sink = lambda statements, deadline=None: sent.append(list(statements))  # noqa: E731
        g = MiniGraph(E, engine="neo4j")

        class _Handle:  # what the Neo4j driver hands out
            def session(self, **kw):
                return _Ctx()

        class _Ctx:
            def __enter__(self):
                return _Sess()

            def __exit__(self, *a):
                return False

        class _Sess:
            def run(self, q, params=None, **kw):
                return g.run(q, params, **kw)

            def execute_write(self, fn):
                class _Tx:
                    def run(_s, q, parameters=None, **kw):
                        return g.run(q, parameters, **kw)

                return fn(_Tx())

        repo = gr.DualWriteNeo4jRepository(_Handle(), secondary_sink=sink, wait_s=5.0)
        out = fwr._apply_reinforcement(repo, {"A|RELATED_TO|B": 2}, 0.2, 0.2, cycle="c5")
        fwr._apply_decay(repo, out, 0.2, ["CHILD_OF"], cycle="c5")
        fwr._set_watermark(repo, 123)
        texts = [q for batch in sent for q, _ in batch]
        self.assertIn(ff.REINFORCEMENT_STAMPED_CYPHER, texts)
        self.assertIn(ff.decay_stamped_cypher("CHILD_OF"), texts)
        self.assertTrue(any("last_watermark_epoch_ms = $epoch_ms" in t and "datetime()" not in t for t in texts))
        for batch in sent:
            for _, params in batch:
                if "cycle" in params:
                    self.assertEqual(params["cycle"], "c5")


class CycleReplay(unittest.TestCase):
    BODY = {"o1": {"edge_participation": [{"edge_id": "A|RELATED_TO|B", "traversal_count": 4, "retrieval_outcome": "hit"}]},
            "o2": {"edge_participation": [{"edge_id": "B|CHILD_OF|C", "traversal_count": 2, "retrieval_outcome": "hit"}]}}

    def _s3(self, objs):
        s3 = mock.MagicMock()
        paginator = mock.MagicMock()
        paginator.paginate.return_value = [{"Contents": [{"Key": k, "LastModified": lm} for k, lm in objs]}]
        s3.get_paginator.return_value = paginator

        def get_object(Bucket, Key):
            body = json.dumps(self.BODY[Key]).encode()
            return {"Body": mock.MagicMock(read=lambda: body)}

        s3.get_object.side_effect = get_object
        return s3

    def _run(self, repo, objs):
        with mock.patch.object(lf, "PATHWAY_TELEMETRY_BUCKET", "bucket"), mock.patch.object(lf, "PATHWAY_TELEMETRY_PREFIX", "p"), \
             mock.patch.object(lf, "GRAPH_EDGE_WEIGHTS", {"RELATED_TO": 1.0, "CHILD_OF": 1.0}):
            return fwr.run_refresh(repo, self._s3(objs), {})

    def test_a_failed_cycle_keeps_the_watermark_and_replays_with_the_same_set_and_id(self):
        g = MiniGraph(E)
        repo = _repo(g, "falkordb")
        objs = [("o1", T(10))]
        g.fail_on = "r:CHILD_OF"
        r1 = self._run(repo, objs)
        self.assertFalse(r1["ok"])
        self.assertNotIn("wm", g.meta)
        first = int(T(10).timestamp() * 1000)
        self.assertEqual(g.meta["pending"], first)
        reinforced_once = g.edges[("A", "RELATED_TO", "B")]["w"]
        # a newer object arrives; the replay must still use only o1 and the same cycle id
        g.fail_on = None
        r2 = self._run(repo, objs + [("o2", T(20))])
        self.assertTrue(r2["applied"])
        self.assertEqual(r2["watermark_epoch_ms"], first)
        self.assertEqual(g.edges[("A", "RELATED_TO", "B")]["cycle"], "c%d" % first)
        self.assertAlmostEqual(g.edges[("A", "RELATED_TO", "B")]["w"], reinforced_once)  # not reinforced a second time
        self.assertEqual(g.meta["pending"], 0)
        # the next cycle then takes o2
        r3 = self._run(repo, objs + [("o2", T(20))])
        self.assertTrue(r3["applied"])
        self.assertEqual(r3["watermark_epoch_ms"], int(T(20).timestamp() * 1000))

    def test_failed_reinforcement_runs_no_decay_and_moves_nothing(self):
        g = MiniGraph(E)
        repo = _repo(g, "falkordb")
        g.fail_on = "UNWIND $rows"
        r = self._run(repo, [("o1", T(10))])
        self.assertFalse(r["ok"])
        self.assertFalse([q for q, _ in g.statements if "MATCH (s)-[r:" in q])
        self.assertNotIn("wm", g.meta)
        self.assertEqual(g.edges[("B", "CHILD_OF", "C")]["w"], 2.0)

    def test_a_pending_cycle_whose_objects_are_gone_is_cleared_and_a_new_cycle_runs(self):
        g = MiniGraph(E)
        repo = _repo(g, "falkordb")
        g.meta["wm"] = 100
        g.meta["pending"] = 500          # unfinished cycle; no object at or below 500 and above the watermark is listed any more
        newer = int(T(50).timestamp() * 1000)
        self.assertGreater(newer, 500)
        r = self._run(repo, [("o1", T(50))])
        self.assertTrue(r["applied"])
        self.assertEqual(r["watermark_epoch_ms"], newer)
        self.assertEqual(g.meta["pending"], 0)
        self.assertEqual(g.edges[("A", "RELATED_TO", "B")]["cycle"], "c%d" % newer)

    def test_a_failed_listing_is_not_gone_telemetry_the_pending_cycle_stays(self):
        g = MiniGraph(E)
        repo = _repo(g, "falkordb")
        g.meta["wm"] = 100
        g.meta["pending"] = 500
        s3 = mock.MagicMock()
        s3.get_paginator.return_value.paginate.side_effect = RuntimeError("AccessDenied")
        with mock.patch.object(lf, "PATHWAY_TELEMETRY_BUCKET", "bucket"), mock.patch.object(lf, "PATHWAY_TELEMETRY_PREFIX", "p"), \
             mock.patch.object(lf, "GRAPH_EDGE_WEIGHTS", {"RELATED_TO": 1.0}):
            r = fwr.run_refresh(repo, s3, {})
        self.assertFalse(r["ok"])
        self.assertEqual(r["reason"], "telemetry listing failed")
        self.assertEqual(g.meta["pending"], 500)                            # not cleared
        self.assertFalse([q for q, _ in g.statements if "UNWIND $rows" in q or "pending_cycle_epoch_ms = $pending_ms" in q])

    def test_a_pending_cycle_that_cannot_be_cleared_starts_nothing(self):
        g = MiniGraph(E)
        repo = _repo(g, "falkordb")
        g.meta["wm"] = 100
        g.meta["pending"] = 500
        g.fail_on = "pending_cycle_epoch_ms = $pending_ms"
        r = self._run(repo, [("o1", T(50))])
        self.assertFalse(r["ok"])
        self.assertFalse([q for q, _ in g.statements if "UNWIND $rows" in q])

    def test_unreadable_pending_cycle_starts_nothing(self):
        g = MiniGraph(E)
        repo = _repo(g, "falkordb")
        g.fail_on = "RETURN m.pending_cycle_epoch_ms"
        r = self._run(repo, [("o1", T(10))])
        self.assertFalse(r["ok"])
        self.assertFalse([q for q, _ in g.statements if "UNWIND $rows" in q])


if __name__ == "__main__":
    unittest.main()
