"""ENC-TSK-V41-0E (ENC-ISS-957): a -gamma titan backfill refuses production tables and the production graph secret."""
import os
import sys

import pytest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "graph_sync"))
sys.path.insert(0, HERE)   # last inserted = first searched: this directory's lambda_function, not graph_sync's
import lambda_function as mod  # noqa: E402

OWN = {"TRACKER_TABLE": "devops-project-tracker-gamma", "DOCUMENTS_TABLE": "documents-gamma",
       "NEO4J_SECRET_NAME": "enceladus/neo4j/auradb-credentials-gamma"}


def _wire(monkeypatch, function_name="devops-titan-embedding-backfill-gamma", stage="", **settings):
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", function_name)
    monkeypatch.setenv("GRAPH_ENGINE", stage)
    monkeypatch.setenv("FALKORDB_FUNCTION_NAME", "fn-gamma")
    for key, value in {**OWN, **settings}.items():
        monkeypatch.setattr(mod, key, value)
    touched = []
    monkeypatch.setattr(mod, "_get_neo4j_driver", lambda: touched.append("graph"))
    monkeypatch.setattr(mod, "_iter_corpus", lambda labels: touched.append("tables") or iter(()))
    return touched


@pytest.mark.parametrize("key,value", [("TRACKER_TABLE", "devops-project-tracker"), ("DOCUMENTS_TABLE", "documents"),
                                       ("NEO4J_SECRET_NAME", "enceladus/neo4j/auradb-credentials")])
@pytest.mark.parametrize("dry_run", [True, False])
def test_a_production_name_on_gamma_is_refused_before_anything_is_read(monkeypatch, key, value, dry_run):
    touched = _wire(monkeypatch, **{key: value})
    with pytest.raises(RuntimeError, match=key):
        mod._run_backfill({"dry_run": dry_run}, False)
    assert touched == []


def test_the_function_engine_needs_no_secret_of_its_own(monkeypatch):
    _wire(monkeypatch, stage="falkordb", NEO4J_SECRET_NAME="enceladus/neo4j/auradb-credentials")
    mod._refuse_foreign_resources()


def test_gamma_names_and_production_functions_run(monkeypatch):
    _wire(monkeypatch)
    mod._refuse_foreign_resources()
    _wire(monkeypatch, function_name="devops-titan-embedding-backfill", TRACKER_TABLE="devops-project-tracker")
    mod._refuse_foreign_resources()
