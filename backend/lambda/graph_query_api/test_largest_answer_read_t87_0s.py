"""ENC-TSK-T87-0S: the plane's largest-answer read uses the reader's own constants and statements (lambda_function.py cannot be imported by the plane)."""
import importlib.util
import os
import sys

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "graph_sync"))
sys.path.insert(0, HERE)
import lambda_function as lf  # noqa: E402


def _ops():
    path = os.path.join(HERE, "..", "..", "..", "infrastructure", "graph-plane", "graph_plane_ops.py")
    spec = importlib.util.spec_from_file_location("graph_plane_ops_for_0s", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_the_planes_values_are_the_readers():
    ops = _ops()
    assert ops.LARGEST_NODE_FETCH_CHUNK == lf._NODE_FETCH_CHUNK
    assert ops.LARGEST_ANSWER_MAX_BYTES == lf.NODE_ANSWER_MAX_BYTES
    assert ops.LARGEST_READ_MAX_SECONDS == lf.NODE_READ_MAX_SECONDS
    assert ops.LARGEST_DEPTHS == (2, lf.MAX_DEPTH)


def test_the_planes_traversal_text_is_the_one_the_reader_builds_for_both_directions():
    from unittest import mock
    ops = _ops()
    seen = []

    class _S:
        def __enter__(self):
            return self

        def __exit__(self, *e):
            return False

        def run(self, cypher, **p):
            seen.append(cypher)
            return []

    class _Repo:
        engine_name = "neo4j"

        def session(self):
            return _S()

    with mock.patch.object(lf._graph_repo, "as_repository", return_value=_Repo()):
        lf._query_traversal(object(), "enceladus", {"record_id": "A", "depth": 5, "edge_type": "RELATES_TO", "direction": "both"})
    assert seen[0] == ops.largest_traversal_statement("RELATES_TO", 5)


def test_the_node_bytes_are_those_of_the_readers_node_to_dict():
    import json
    ops = _ops()

    class _N(dict):
        labels = ["Task", "Issue"]

    props = {"record_id": "A", "title": "alpha", "embedding": [0.1] * 256, "n": 3}
    reader = len(json.dumps(lf._node_to_dict(_N(props)), default=str))
    cell = {"properties": props, "labels": ["Task", "Issue"]}
    assert ops._node_answer_bytes(cell) == reader


def test_the_reader_answers_an_engine_timeout_as_422_not_retryable_as_the_plane_reports():
    import json
    from unittest import mock
    ops = _ops()

    def boom(*a):
        raise lf._graph_repo.GraphQueryTimeLimit("the engine ended the statement at its time limit: Query timed out")
    with mock.patch.object(lf, "_get_neo4j_driver", return_value=object()), mock.patch.dict(lf.SEARCH_HANDLERS, {"traversal": boom}):
        resp = lf._handle_search({"queryStringParameters": {"search_type": "traversal", "project_id": "enceladus", "record_id": "A", "depth": "5"}})
    body = json.loads(resp["body"])
    env = body["error_envelope"]
    assert {"status": resp["statusCode"], "code": env["code"], "retryable": env["retryable"]} == ops.LARGEST_READER_ON_ENGINE_TIMEOUT
    assert env["details"]["search_type"] == "traversal" and env["details"]["cause"] == "GraphQueryTimeLimit"
    assert "smaller depth" in env["details"]["hint"] and "narrower filter" in env["details"]["hint"] and "GRAPH_UNAVAILABLE" not in json.dumps(body)


def test_any_other_function_failure_is_still_503_unavailable_retryable():
    import json
    from unittest import mock

    def boom(*a):
        raise lf._graph_repo.GraphFunctionError("graph function error: Task timed out after 25.00 seconds")
    with mock.patch.object(lf, "_get_neo4j_driver", return_value=object()), mock.patch.dict(lf.SEARCH_HANDLERS, {"traversal": boom}):
        resp = lf._handle_search({"queryStringParameters": {"search_type": "traversal", "project_id": "enceladus", "record_id": "A"}})
    env = json.loads(resp["body"])["error_envelope"]
    assert resp["statusCode"] == 503 and env["code"] == "GRAPH_UNAVAILABLE" and env["retryable"] is True
