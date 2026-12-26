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


# ENC-TSK-T85-0P: the ONLY intentional changes to a Neo4j statement since the pre-seam tree. The golden file stays as
# generated at 8b76abc4; each entry names the call, the statement's position, the exact old text and the exact new
# text (the snapshot's relationship is ENC-TSK-1 -> ENC-TSK-2, both Task ends). Anything else that differs still fails.
INTENTIONAL_CHANGES = {
    ("gs._upsert_relationship_edge", 2): (
        "MATCH (s {record_id: $source_id}), (t {record_id: $target_id}) MERGE",
        "MATCH (s:Task {record_id: $source_id}), (t:Task {record_id: $target_id}) MERGE"),
    ("gs._delete_relationship_edge", 0): (
        "MATCH (s {record_id: $source_id})-[r:",
        "MATCH (s:Task {record_id: $source_id})-[r:"),
    # ENC-TSK-T85-0D: the lambda2 seed query takes only a node that has a record_id.
    ("gqa._laplacian_giant_component_sample", 0): (
        "coalesce(m.is_placeholder, false) = false RETURN n.record_id AS seed",
        "coalesce(m.is_placeholder, false) = false AND n.record_id IS NOT NULL RETURN n.record_id AS seed"),
    ("gqa._query_laplacian", 0): (
        "coalesce(m.is_placeholder, false) = false RETURN n.record_id AS seed",
        "coalesce(m.is_placeholder, false) = false AND n.record_id IS NOT NULL RETURN n.record_id AS seed"),
}


def _golden_with_intentional_changes(golden):
    out = copy.deepcopy(golden)
    for c in out:
        for (call, pos), (old, new) in INTENTIONAL_CHANGES.items():
            if c["call"] != call:
                continue
            text = c["statements"][pos]["text"]
            assert old in text, (call, pos)
            text = text.replace(old, new, 1)
            if call == "gs._delete_relationship_edge":
                assert "]->(t {record_id: $target_id}) DELETE r" in text, text  # the delete names both ends
                text = text.replace("]->(t {record_id: $target_id}) DELETE r", "]->(t:Task {record_id: $target_id}) DELETE r", 1)
            c["statements"][pos]["text"] = text
    return out


def test_neo4j_statements_are_byte_identical_to_the_pre_seam_tree():
    golden = _golden_with_intentional_changes(json.load(open(GOLDEN)))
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


def test_only_the_listed_calls_differ_from_the_untouched_golden_file():
    golden = json.load(open(GOLDEN))
    got = _snapshot()
    assert len(golden) == len(got)
    changed = sorted(g["call"] for g, n in zip(golden, got) if g != n)
    assert changed == sorted(call for call, _ in INTENTIONAL_CHANGES), changed
