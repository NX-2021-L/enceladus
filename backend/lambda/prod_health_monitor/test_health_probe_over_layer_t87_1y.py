"""ENC-TSK-T87-1Y: with the monitor flipped to FalkorDB on gamma (GRAPH_ENGINE falkordb, the function named, the graph key set) its only graph
contact is ONE health invoke of the in-network function: no Cypher statement is sent. Runs over the layer's REAL source when IOKIT_LAYER_SRC names
the directory holding iokit_graph (otherwise the layer-bound tests are skipped, as in the other layer tests)."""
import io
import json
import os
import sys

import pytest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "graph_sync"))
LAYER = os.environ.get("IOKIT_LAYER_SRC", "")
if LAYER and os.path.isdir(os.path.join(LAYER, "iokit_graph")):
    sys.path.insert(0, LAYER)
sys.path.insert(0, HERE)   # last inserted = first searched: this directory's lambda_function
import graph_repo  # noqa: E402
import lambda_function as mod  # noqa: E402

needs_layer = pytest.mark.skipif(not (LAYER and os.path.isdir(os.path.join(LAYER, "iokit_graph"))), reason="IOKIT_LAYER_SRC not set")


class _Client:
    def __init__(self, reply=None, function_error=None):
        self.calls, self.reply, self.function_error = [], reply or {"healthy": True, "module_version": 60003, "config": {}}, function_error

    def invoke(self, FunctionName, InvocationType, Payload):
        self.calls.append((FunctionName, json.loads(Payload)))
        out = {"Payload": io.BytesIO(json.dumps(self.reply).encode())}
        if self.function_error:
            out["FunctionError"] = "Unhandled"
        return out


def _env(monkeypatch, client):
    monkeypatch.setenv("GRAPH_ENGINE", "falkordb")
    monkeypatch.setenv("FALKORDB_FUNCTION_NAME", "enceladus-graph-gamma-fn")
    monkeypatch.setenv("GRAPH_DUAL_WRITE_GRAPH", "enceladus-gamma")
    monkeypatch.setattr(graph_repo.FunctionEngine, "_lambda", lambda self: client)
    monkeypatch.setattr(mod, "_get_secrets", lambda: (_ for _ in ()).throw(AssertionError("no secret on the function path")))


@needs_layer
def test_the_flipped_monitor_sends_one_health_invoke_and_no_statement(monkeypatch):
    client = _Client()
    _env(monkeypatch, client)
    assert mod.check_neo4j("") == {"service": "neo4j", "healthy": True}
    assert [c[1]["op"] for c in client.calls] == ["health"], client.calls          # one invoke, the health op, nothing else
    assert all(c[0] == "enceladus-graph-gamma-fn" for c in client.calls)
    assert not any("query" in c[1] or "statements" in c[1] for c in client.calls)


@needs_layer
def test_a_refused_or_failed_health_read_is_reported_unhealthy_not_raised(monkeypatch):
    for reply, ferr in (({"error": "Max pending queries exceeded"}, False), ({"errorMessage": "boom"}, True)):
        client = _Client(reply=reply, function_error=ferr)
        _env(monkeypatch, client)
        out = mod.check_neo4j("")
        assert out["service"] == "neo4j" and out["healthy"] is False and out["error"], (reply, out)
        assert [c[1]["op"] for c in client.calls] == ["health"]
