"""ENC-TSK-T83 (DOC-3E8A49AA7305 section 4): the Neo4j no-op proof.

Runs the statement-emitting code of the six graph functions, the helper modules and the two
tools against a RECORDING driver and prints every statement (exact text) with its parameter
names as JSON. The golden file is generated from the tree as it was BEFORE the seam
(v4/main 8b76abc4, one commit before ENC-TSK-T83-0A); the test runs this module over the
current tree in a clean interpreter and compares. With the engine at neo4j (the default) the
two outputs must be identical, so "no change to production statements" is checked on every push.

usage: python3 -I neo4j_statement_snapshot.py <tree-root>   (prints JSON)
Works on trees with and without graph_repo.py (it only hands the code a driver).
"""
import importlib.util
import json
import os
import sys

REC = []


class _Row(dict):
    """A row whose every column reads as 1, so code that indexes a single() row keeps going."""

    def __getitem__(self, key):
        return 1

    def get(self, key, default=None):
        return 1


class _Result:
    def __iter__(self):
        return iter(())

    def single(self, *a, **k):
        return _Row()

    def consume(self):
        return type("S", (), {"counters": type("C", (), {})()})()

    def data(self):
        return []


class _Tx:
    def run(self, query, parameters=None, **kw):
        params = dict(parameters or {})
        params.update(kw)
        REC.append({"text": str(query), "params": sorted(params)})
        return _Result()


class _Session:
    def __init__(self, kw):
        REC.append({"open_session_kwargs": sorted(kw)}) if kw else None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def run(self, query, parameters=None, **kw):
        return _Tx().run(query, parameters, **kw)

    def execute_read(self, fn, *a, **k):
        return fn(_Tx(), *a, **k)

    def execute_write(self, fn, *a, **k):
        return fn(_Tx(), *a, **k)

    def close(self):
        pass


class _Driver:
    def session(self, **kw):
        return _Session(kw)

    def verify_connectivity(self):
        pass

    def close(self):
        pass


def _load(root, rel, name):
    path = os.path.join(root, rel)
    d = os.path.dirname(path)
    sys.path.insert(0, d)
    sibs = os.path.join(root, "backend", "lambda", "graph_sync")
    if os.path.isdir(sibs) and sibs not in sys.path:
        sys.path.append(sibs)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _call(out, label, fn, *a, **k):
    start = len(REC)
    err = None
    try:
        fn(*a, **k)
    except BaseException as exc:  # noqa: BLE001 - a raised error is part of the snapshot
        err = type(exc).__name__
    out.append({"call": label, "statements": REC[start:], "error": err})
    del REC[start:]


def run(root):
    os.environ.pop("GRAPH_ENGINE", None)
    os.environ.setdefault("AWS_DEFAULT_REGION", "us-west-2")
    out = []
    drv = _Driver()
    L = os.path.join(root, "backend", "lambda")
    gqa = _load(root, "backend/lambda/graph_query_api/lambda_function.py", "snap_gqa")
    P = {"record_id": "ENC-TSK-1", "depth": 2, "query": "graph seam", "from_record_id": "ENC-TSK-1",
         "to_record_id": "ENC-TSK-2", "record_type": "task", "direction": "up", "edge_type": "CHILD_OF"}
    for name in ("_query_traversal", "_query_neighbors", "_query_path", "_query_keyword", "_query_laplacian",
                 "_query_adjacency", "_query_sheaf_cohomology"):
        _call(out, f"gqa.{name}", getattr(gqa, name), drv, "enceladus", dict(P))
        _call(out, f"gqa.{name}[explicit ids]", getattr(gqa, name), drv, "enceladus",
              {**P, "record_ids": "ENC-TSK-1,ENC-TSK-2", "ids": "ENC-TSK-1,ENC-TSK-2"})
    _call(out, "gqa._read_anchor_embedding", gqa._read_anchor_embedding, drv, "enceladus", "ENC-TSK-1")
    _call(out, "gqa._hybrid_vector_ranks", gqa._hybrid_vector_ranks, drv, "enceladus", [0.1] * 4, 25)
    _call(out, "gqa._hybrid_vector_ranks[task]", gqa._hybrid_vector_ranks, drv, "enceladus", [0.1] * 4, 25, "task")
    _call(out, "gqa._anchor_degree", gqa._anchor_degree, drv, "enceladus", "ENC-TSK-1")
    _call(out, "gqa._hybrid_graph_ranks_cypher_fallback", gqa._hybrid_graph_ranks_cypher_fallback, drv, "enceladus",
          "ENC-TSK-1", 25)
    _call(out, "gqa._hybrid_keyword_ranks", gqa._hybrid_keyword_ranks, drv, "enceladus", "graph seam shadcn/ui", 25)
    _call(out, "gqa._hybrid_keyword_ranks[task]", gqa._hybrid_keyword_ranks, drv, "enceladus", "graph seam", 25, "task")
    _call(out, "gqa._fetch_nodes_by_record_ids", gqa._fetch_nodes_by_record_ids, drv, "enceladus", ["ENC-TSK-1"])
    _call(out, "gqa._reconstruct_pathway_edges", gqa._reconstruct_pathway_edges, drv, "enceladus", "ENC-TSK-1",
          ["ENC-TSK-1", "ENC-TSK-2"])
    for name in ("_hybrid_graph_ranks_gds", "_hybrid_graph_ranks_gds_warm"):
        _call(out, f"gqa.{name}", getattr(gqa, name), drv, "enceladus", "ENC-TSK-1", 25)
    for name in ("_refresh_standing_projection", "_standing_projection_status"):
        _call(out, f"gqa.{name}", getattr(gqa, name), drv, "enceladus")
    _call(out, "gqa._check_gds_available", gqa._check_gds_available, drv)
    _call(out, "gqa._laplacian_giant_component_sample", gqa._laplacian_giant_component_sample, drv, "enceladus", 50)

    fwr = _load(root, "backend/lambda/graph_query_api/flow_weight_refresh.py", "snap_fwr")
    _call(out, "fwr._get_watermark", fwr._get_watermark, drv)
    _call(out, "fwr._set_watermark", fwr._set_watermark, drv, 123)
    legacy = "4:abc-def:7"
    _call(out, "fwr._apply_reinforcement[legacy ids]", fwr._apply_reinforcement, drv, {legacy: 2}, 0.2, 0.2)
    _call(out, "fwr._apply_decay", fwr._apply_decay, drv, [legacy], 0.2, ["RELATED_TO", "CHILD_OF"])

    dd = _load(root, "backend/lambda/graph_query_api/dedup_convergence.py", "snap_dd")
    _call(out, "dedup.compute_graph_signals", dd.compute_graph_signals, drv, "enceladus")
    pp = _load(root, "backend/lambda/graph_query_api/inproc_ppr.py", "snap_ppr")
    _call(out, "ppr._load_edges", pp._load_edges, drv, "enceladus", ["RELATED_TO", "CHILD_OF"], "flow_weight")
    fe = _load(root, "backend/lambda/graph_query_api/flow_weight_entropy.py", "snap_fwe")
    _call(out, "fwe.compute_from_session", fe.compute_from_session, _Session({}), "enceladus")

    ghm = _load(root, "backend/lambda/graph_health_metrics/lambda_function.py", "snap_ghm")
    _call(out, "ghm._compute_metrics", ghm._compute_metrics, drv)
    tb = _load(root, "backend/lambda/titan_embedding_backfill/lambda_function.py", "snap_titan")
    _call(out, "titan._probe_existing_hash", tb._probe_existing_hash, drv, "ENC-TSK-1", "Task", "enceladus")
    _call(out, "titan._coverage_for_label", tb._coverage_for_label, drv, "Task")
    nb = _load(root, "backend/lambda/neo4j_backup/lambda_function.py", "snap_backup")
    _call(out, "backup.collect_schema", nb.collect_schema, drv)
    _call(out, "backup.collect_schema[database]", nb.collect_schema, drv, "neo4j")
    _call(out, "backup.iter_pages[node]", lambda: list(nb.iter_pages(drv, nb.NODE_PAGE_CYPHER, 10, None, 1)))
    _call(out, "backup.iter_pages[rel]", lambda: list(nb.iter_pages(drv, nb.REL_PAGE_CYPHER, 10, "neo4j", 1)))
    mon = _load(root, "backend/lambda/prod_health_monitor/lambda_function.py", "snap_mon")
    out.append({"call": "monitor.check_neo4j", "statements": [], "error": None,
                "source_has_driver_call": "verify_connectivity" in open(
                    os.path.join(root, "backend/lambda/prod_health_monitor/lambda_function.py")).read()})

    gs = _load(root, "backend/lambda/graph_sync/lambda_function.py", "snap_gs")
    rec = {"record_id": "ENC-TSK-1", "record_type": "task", "project_id": "enceladus", "title": "t",
           "status": "open", "parent": "ENC-PLN-1", "related_task_ids": ["ENC-TSK-2"], "related_issue_ids": ["ENC-ISS-1"],
           "related_feature_ids": ["ENC-FTR-1"], "components": ["comp-a"], "history": [], "source_id": "ENC-TSK-1",
           "target_id": "ENC-TSK-2", "relationship_type": "related-to", "status_rel": "active"}
    tx = _Tx()
    for name, args in (("_upsert_project_node", ("enceladus",)), ("_purge_orphan_placeholders", (set(),)),
                       ("_delete_relationship_edge", ("rel#a#b#c",)), ("_read_node_version_seq", ("Task", "ENC-TSK-1")),
                       ("_read_existing_embedding_hash", ("Task", "ENC-TSK-1")),
                       ("_write_embedding", ("Task", "ENC-TSK-1", {"embedding": [0.1], "embedding_text_hash": "h"})),
                       ("_upsert_node", (rec,)), ("_reconcile_edges", (rec,)),
                       ("_upsert_relationship_edge", (rec,)), ("_delete_node", ("ENC-TSK-1",)),
                       ("_merge_placeholder", ("Task", "ENC-TSK-9", "enceladus")),
                       ("_upsert_agent_node", ({"record_id": "agent#1", "record_type": "agent_session"},)),
                       ("_reconcile_agent_edges", ({"record_id": "agent#1", "record_type": "agent_session"},))):
        fn = getattr(gs, name, None)
        if fn is not None:
            _call(out, f"gs.{name}", fn, tx, *args)
    return out


if __name__ == "__main__":
    print(json.dumps(run(os.path.abspath(sys.argv[1])), indent=1, sort_keys=True))
