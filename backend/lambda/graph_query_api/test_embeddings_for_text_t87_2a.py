"""ENC-TSK-T87-2A: the embeddings_for statement is a module constant (the plane's read-compare block runs the reader's own text) and the handler sends exactly it."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lambda_function as lf  # noqa: E402


def test_the_constant_is_the_text_the_handler_has_always_sent():
    assert lf._EMBEDDINGS_FOR_CYPHER == ("MATCH (n) WHERE n.project_id = $project_id AND n.record_id IN $record_ids "
                                         "RETURN n.record_id AS record_id, n.`embedding` AS embedding, labels(n) AS labels")


def test_the_handler_sends_the_constant_and_never_asks_the_function_to_omit_the_embedding():
    import inspect

    src = inspect.getsource(lf._handle_embeddings_for)
    assert "cypher = _EMBEDDINGS_FOR_CYPHER" in src and "omit" not in src
