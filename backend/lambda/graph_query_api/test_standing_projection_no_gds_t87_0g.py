"""ENC-TSK-T87-0G / T85-0K (4): the standing-projection stamp is never reached on an engine without GDS."""
import os
import sys

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "graph_sync"))
sys.path.insert(0, HERE)   # last inserted = first searched: this directory's lambda_function, not graph_sync's
import graph_repo  # noqa: E402
import lambda_function as lf  # noqa: E402


def test_the_standing_projection_stamp_is_never_reached_on_an_engine_without_gds(monkeypatch):
    """ENC-TSK-T87-0G / T85-0K (4): lambda_function.py's GdsProjectionMeta stamp (datetime(), timestamp()) sits behind the GDS refresh. On
    FalkorDB the refresh returns before it sends ANY statement (_gds_repo is None: the engine refuses GDS), whatever GRAPH_SIGNAL_MODE says."""
    sent = []

    class _Repo:
        engine_name = "falkordb"
        supports_gds = False

        def require_gds(self):
            raise graph_repo.UnsupportedOnEngine("graph data science is not available on engine 'falkordb'")

        def session(self):
            sent.append("session opened")
            raise AssertionError("no session may be opened on an engine without GDS")

    monkeypatch.setattr(lf._graph_repo, "as_repository", lambda handle: _Repo())
    monkeypatch.setattr(lf, "_GDS_HARD_DISABLED", False)
    monkeypatch.setattr(lf, "_standing_projection_name", lambda project_id: "standing-" + project_id)
    for mode in ("cypher_fallback", "inproc_ppr", ""):
        monkeypatch.setenv("GRAPH_SIGNAL_MODE", mode)
        out = lf._refresh_standing_projection(object(), "enceladus")
        assert out == {"refreshed": False, "reason": "UNSUPPORTED_ON_ENGINE", "project_id": "enceladus"}
    assert sent == []
