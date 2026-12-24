"""ENC-TSK-T83 / DOC-3E8A49AA7305 section 4: with the engine at neo4j every statement the six graph
functions send to Aura is unchanged from the tree before the seam (v4/main 8b76abc4, the commit
before ENC-TSK-T83-0A). The golden file was generated from that commit by
neo4j_statement_snapshot.py; this test regenerates the snapshot from the current tree in a clean
interpreter and compares text, parameter names, call order and raised errors."""
import copy
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
GOLDEN = os.path.join(HERE, "golden_neo4j_statements_pre_seam_8b76abc4.json")


def _snapshot(env_extra=None):
    env = {k: v for k, v in os.environ.items() if k != "GRAPH_ENGINE"}
    env["PYTHONHASHSEED"] = "0"  # set iteration order must not change the statement order
    env.update(env_extra or {})
    r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "neo4j_statement_snapshot.py"), ROOT],
                       capture_output=True, text=True, env=env, check=True)
    return json.loads(r.stdout)


def _first_diff(a, b):
    for x, y in zip(a, b):
        if x != y:
            return x["call"]
    return None if len(a) == len(b) else "length"


def test_neo4j_statements_are_byte_identical_to_the_pre_seam_tree():
    golden = json.load(open(GOLDEN))
    got = _snapshot()
    assert _first_diff(golden, got) is None, _first_diff(golden, got)
    assert got == golden


def test_snapshot_covers_the_changed_surfaces():
    golden = json.load(open(GOLDEN))
    calls = {c["call"] for c in golden}
    for needed in ("gqa._reconstruct_pathway_edges", "fwr._apply_reinforcement[legacy ids]", "fwr._apply_decay",
                   "gqa._hybrid_vector_ranks", "dedup.compute_graph_signals", "gqa._query_path",
                   "gqa._hybrid_keyword_ranks", "backup.collect_schema", "ghm._compute_metrics",
                   "gs._reconcile_edges", "titan._coverage_for_label",
                   "gqa._hybrid_keyword_ranks[fulltext fails -> token fallback]", "gqa._query_traversal[both]",
                   "gs.batched_repository_flush", "gs.batched_repository_flush[batch fails -> per record]",
                   "backfill.report_counts", "backup.export_nodes", "gs._project_recipe_head"):
        assert needed in calls, needed
    assert len(golden) >= 83 and sum(len(c["statements"]) for c in golden) >= 190


def test_negative_control_the_comparison_notices_a_changed_statement():
    golden = json.load(open(GOLDEN))
    tampered = copy.deepcopy(golden)
    for c in tampered:
        if c["call"] == "fwr._apply_decay":
            c["statements"][0]["text"] = c["statements"][0]["text"].replace("elementId(r)", "id(r)")
    assert _first_diff(golden, tampered) == "fwr._apply_decay"
