"""ENC-TSK-T87-0F: graph_health_metrics opens the function engine only for the stage falkordb with the function named."""
import os
import sys

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "graph_sync"))
sys.path.insert(0, HERE)   # last inserted = first searched: this directory's lambda_function, not graph_sync's
import graph_repo  # noqa: E402
sys.path.append(os.path.join(HERE, "..", "graph_query_api"))
import importlib.util  # noqa: E402

# a private copy of the module: another test file replaces mod._get_neo4j_driver and never puts it back
_spec = importlib.util.spec_from_file_location("ghm_lambda_t87_0f", os.path.join(HERE, "lambda_function.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


def test_the_function_stage_opens_without_the_neo4j_package_or_secret(monkeypatch):
    monkeypatch.setattr(mod, "_neo4j_driver", None)
    monkeypatch.setenv("GRAPH_ENGINE", "falkordb")
    monkeypatch.setenv("FALKORDB_FUNCTION_NAME", "fn-gamma")
    seen = {}
    monkeypatch.setattr(graph_repo, "require_driver", lambda engine=None: (_ for _ in ()).throw(ImportError("no neo4j")))
    monkeypatch.setattr(mod, "_get_neo4j_creds", lambda: (_ for _ in ()).throw(AssertionError("no secret in the function stage")))
    monkeypatch.setattr(graph_repo, "open_repository", lambda creds, **kw: seen.update(creds=creds) or "REPO")
    assert mod._get_neo4j_driver() == "REPO" and seen["creds"] == {}


def test_every_other_stage_is_unchanged_including_a_missing_package(monkeypatch):
    for stage in ("neo4j", "dual-write", ""):
        monkeypatch.setattr(mod, "_neo4j_driver", None)
        monkeypatch.setenv("GRAPH_ENGINE", stage)
        monkeypatch.setenv("FALKORDB_FUNCTION_NAME", "fn-gamma")
        seen = {}
        monkeypatch.setattr(graph_repo, "require_driver", lambda engine=None: None)
        monkeypatch.setattr(mod, "_get_neo4j_creds", lambda: {"NEO4J_URI": "bolt://x", "NEO4J_PASSWORD": "p"})
        monkeypatch.setattr(graph_repo, "open_repository", lambda creds, **kw: seen.update(creds=creds) or "REPO")
        assert mod._get_neo4j_driver() == "REPO"
        assert seen["creds"] == {"NEO4J_URI": "bolt://x", "NEO4J_USERNAME": "neo4j", "NEO4J_PASSWORD": "p"}
        monkeypatch.setattr(mod, "_neo4j_driver", None)
        monkeypatch.setattr(graph_repo, "require_driver", lambda engine=None: (_ for _ in ()).throw(ImportError("no neo4j")))
        try:
            mod._get_neo4j_driver()
            raise AssertionError("a missing neo4j package must still raise outside the function stage")
        except ImportError:
            pass
