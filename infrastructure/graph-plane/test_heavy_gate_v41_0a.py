#!/usr/bin/env python3
"""ENC-TSK-V41-0A: the graph function runs one heavy query at a time and keeps the rest of the engine for cheap reads."""
import pathlib
import sys
import threading
import types
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from test_graph_plane_deploy import graph_function_code  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[2]


class FakeRedis:
    """SET NX PX, GET and DEL, as the engine host answers them. No expiry: a test frees a key itself."""

    def __init__(self):
        self.keys = {}
        self.lock = threading.Lock()

    def ping(self):
        return True

    def set(self, key, value, nx=False, px=None):
        with self.lock:
            if nx and key in self.keys:
                return None
            self.keys[key] = value
            return True

    def get(self, key):
        v = self.keys.get(key)
        return None if v is None else v.encode()  # bytes, as the client answers without decode_responses

    def delete(self, key):
        self.keys.pop(key, None)


class FakeGraph:
    def __init__(self, on_query):
        self.on_query = on_query

    def query(self, q, params=None):
        return self.on_query(q)

    ro_query = query


def load(on_query):
    redis = FakeRedis()
    db = types.SimpleNamespace(connection=redis, select_graph=lambda name: FakeGraph(on_query))
    fake_boto3 = types.ModuleType("boto3")
    fake_boto3.client = lambda name, **kw: None
    fake_falkor = types.ModuleType("falkordb")
    fake_falkor.FalkorDB = lambda **kw: db
    saved = {k: sys.modules.get(k) for k in ("boto3", "falkordb")}
    sys.modules["boto3"], sys.modules["falkordb"] = fake_boto3, fake_falkor
    try:
        ns = {}
        exec(graph_function_code(ROOT), ns)
    finally:
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v
    ns["_state"]["db"] = db
    return ns, redis


RESULT = types.SimpleNamespace(header=[], result_set=[])


def event(heavy):
    out = {"op": "query", "graph": "g", "cypher": "MATCH (n) RETURN n", "read_only": True}
    if heavy:
        out["heavy"] = True
    return out


class HeavyGate(unittest.TestCase):
    def test_a_cheap_query_touches_no_gate_key(self):
        ns, redis = load(lambda q: RESULT)
        redis.set = lambda *a, **k: self.fail("a cheap query claimed a slot")
        self.assertIn("rows", ns["handler"](event(False), None))

    def test_a_heavy_query_takes_the_slot_and_gives_it_back(self):
        seen = []
        ns, redis = load(lambda q: seen.append(sorted(redis.keys)) or RESULT)
        self.assertIn("rows", ns["handler"](event(True), None))
        self.assertEqual(seen, [["graph-gate:heavy:0"]])
        self.assertEqual(redis.keys, {})

    def test_the_slot_is_given_back_when_the_query_fails(self):
        def boom(q):
            raise RuntimeError("Query timed out")

        ns, redis = load(boom)
        with self.assertRaises(RuntimeError):
            ns["handler"](event(True), None)
        self.assertEqual(redis.keys, {})

    def test_with_the_slot_held_a_heavy_query_is_refused_and_never_reaches_the_engine(self):
        ns, redis = load(lambda q: self.fail("the engine was asked"))
        ns["_HEAVY_WAIT_S"] = 0.05
        redis.keys["graph-gate:heavy:0"] = "someone"
        self.assertEqual(ns["handler"](event(True), None), {"error": "heavy_query_busy"})
        self.assertEqual(redis.keys, {"graph-gate:heavy:0": "someone"})

    def test_a_waiter_runs_when_the_slot_is_freed(self):
        ns, redis = load(lambda q: RESULT)
        redis.keys["graph-gate:heavy:0"] = "someone"
        timer = threading.Timer(0.1, lambda: redis.delete("graph-gate:heavy:0"))
        timer.start()
        try:
            self.assertIn("rows", ns["handler"](event(True), None))
        finally:
            timer.cancel()
        self.assertEqual(redis.keys, {})

    def test_with_every_waiting_place_taken_the_refusal_is_immediate(self):
        ns, redis = load(lambda q: self.fail("the engine was asked"))
        ns["_HEAVY_WAIT_S"] = 60
        redis.keys["graph-gate:heavy:0"] = "someone"
        for i in range(ns["_HEAVY_WAITERS"]):
            redis.keys["graph-gate:wait:%d" % i] = "someone"
        ns["time"] = types.SimpleNamespace(time=ns["time"].time, sleep=lambda s: self.fail("it waited"))
        self.assertEqual(ns["handler"](event(True), None), {"error": "heavy_query_busy"})

    def test_another_holders_slot_is_never_deleted(self):
        ns, redis = load(lambda q: redis.keys.__setitem__("graph-gate:heavy:0", "later-holder") or RESULT)
        ns["handler"](event(True), None)
        self.assertEqual(redis.keys, {"graph-gate:heavy:0": "later-holder"})

    def test_the_wait_and_the_engine_limit_fit_the_callers_call_timeout(self):
        ns, _ = load(lambda q: RESULT)
        self.assertLessEqual(ns["_HEAVY_WAIT_S"] + 10, 15)  # engine default limit 10 s, caller gives up at 15 s


if __name__ == "__main__":
    unittest.main()
