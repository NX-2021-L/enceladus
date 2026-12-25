"""ENC-TSK-T87-0T: the engine's own time-limit refusal is its own error; every other function failure stays GraphFunctionError."""
import json

import pytest

import graph_repo as gr


class _Client:
    def __init__(self, payload=None, function_error=None):
        self.payload, self.function_error = payload, function_error

    def invoke(self, **kw):
        raw = json.dumps(self.payload).encode()
        out = {"Payload": type("P", (), {"read": lambda self_: raw})()}
        if self.function_error:
            out["FunctionError"] = "Unhandled"
        return out


def _engine(client):
    return gr.FunctionEngine("fn", "g", client=client)


def test_the_engines_query_timed_out_reply_is_its_own_error():
    eng = _engine(_Client({"error": "Query timed out"}))
    with pytest.raises(gr.GraphQueryTimeLimit):
        eng.query("MATCH (n) RETURN n")


def test_the_engines_text_inside_a_function_error_is_also_its_own_error():
    eng = _engine(_Client({"errorMessage": "ResponseError: Query timed out"}, function_error=True))
    with pytest.raises(gr.GraphQueryTimeLimit):
        eng.query("MATCH (n) RETURN n")


@pytest.mark.parametrize("payload,function_error", [
    ({"errorMessage": "2026-12-25T09:00:00Z Task timed out after 25.00 seconds"}, True),
    ({"error": "Task timed out after 25.00 seconds"}, False),
    ({"error": "Read timeout on endpoint URL"}, False),
    ({"error": "Invalid input"}, False),
    ({"errorMessage": "boom"}, True)])
def test_a_timeout_of_the_function_or_the_network_and_any_other_error_stay_graph_function_error(payload, function_error):
    eng = _engine(_Client(payload, function_error))
    with pytest.raises(gr.GraphFunctionError) as ei:
        eng.query("MATCH (n) RETURN n")
    assert not isinstance(ei.value, gr.GraphQueryTimeLimit)


def test_the_read_repository_path_follows_the_same_rule():
    for payload, exc in (({"error": "Query timed out"}, gr.GraphQueryTimeLimit), ({"error": "Task timed out after 8.00 seconds"}, gr.GraphFunctionError)):
        repo = gr.FunctionReadRepository("fn", "g", client=_Client(payload))
        with pytest.raises(exc) as ei:
            repo._rows("MATCH (n) RETURN n", {})
        assert type(ei.value) is exc


def test_the_two_error_classes_are_distinct():
    assert not issubclass(gr.GraphQueryTimeLimit, gr.GraphFunctionError) and not issubclass(gr.GraphFunctionError, gr.GraphQueryTimeLimit)
    assert gr.engine_time_limit("redis.exceptions.ResponseError: QUERY TIMED OUT") and not gr.engine_time_limit("Task timed out after 3 seconds")
