"""ENC-TSK-T85-0P: the relationship edge upsert and delete name the label of each end when _infer_label_from_id knows it,
so the lookup can use an index instead of scanning every node; an end whose label is not known keeps the label-less match.

What happens to a node whose label differs from the inferred one (said here, not hidden):
  TODAY   MATCH (s {record_id: $id}) matches EVERY node with that record_id. _merge_placeholder has just MERGEd a node with
          the INFERRED label, so when a real node of another label carries the same record_id, both nodes match and the edge is
          written to both.
  AFTER   the match names the inferred label: the edge is written to the inferred-label node only (the placeholder or the real
          node of that label). The node of the other label no longer receives it. Ids come in one label per prefix
          (ID_PREFIX_TO_LABEL), so that state is an id carried by a node of a foreign label: a data fault, not a normal case.

KNOWN LIMIT (lead's decision, 2026-12-24): in the gamma export of 2026-12-24 03:20Z (7853 nodes, 20939 relationships; census run
51583703430) 266 of 7853 nodes are Task nodes whose id shape no prefix explains. An edge end with such an id keeps the label-less match
(correct, never skipped, never a guessed label), which reads every node: slower, not wrong. If the dual-write timings show those writes
matter, the id shapes are named then and the inference extended."""
import os
import re
import sys
import importlib.util
from unittest.mock import MagicMock

HERE = os.path.dirname(os.path.abspath(__file__))


def _lf():
    spec = importlib.util.spec_from_file_location("graph_sync_edge_labels_t85_0p", os.path.join(HERE, "lambda_function.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.path.insert(0, HERE)
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.path.remove(HERE)
    return mod


def _queries(tx):
    return [(c.args[0], c.kwargs) for c in tx.run.call_args_list]


def _edge_query(tx):
    return [q for q, _ in _queries(tx) if "MERGE (s)-[r:" in q][0]


REC = {"relationship_type": "relates-to", "source_id": "ENC-TSK-A01", "target_id": "ENC-ISS-B01", "project_id": "enceladus"}


def test_known_labels_name_both_ends_and_change_nothing_else():
    lf = _lf()
    tx = MagicMock()
    lf._upsert_relationship_edge(tx, dict(REC))
    q = _edge_query(tx)
    assert q.startswith("MATCH (s:Task {record_id: $source_id}), (t:Issue {record_id: $target_id}) MERGE (s)-[r:RELATED_TO {source_id: $source_id, target_id: $target_id}]->(t) SET r += $props RETURN count(*) AS n")
    # the same rows: same parameters, the placeholders still created for both ends first
    kw = [k for qq, k in _queries(tx) if qq is q][0]
    assert (kw["source_id"], kw["target_id"]) == ("ENC-TSK-A01", "ENC-ISS-B01")
    assert len([1 for qq, _ in _queries(tx) if "is_placeholder = true" in qq]) == 2


def test_one_end_without_a_known_label_stays_label_less():
    lf = _lf()
    tx = MagicMock()
    lf._upsert_relationship_edge(tx, dict(REC, target_id="LEGACYFLAT"))
    q = _edge_query(tx)
    assert "MATCH (s:Task {record_id: $source_id}), (t {record_id: $target_id})" in q
    tx2 = MagicMock()
    lf._upsert_relationship_edge(tx2, dict(REC, source_id="LEGACYFLAT", target_id="LEGACYTWO"))
    assert "MATCH (s {record_id: $source_id}), (t {record_id: $target_id})" in _edge_query(tx2)


def test_delete_names_the_same_labels_and_keeps_the_ownership_scope():
    lf = _lf()
    tx = MagicMock()
    lf._delete_relationship_edge(tx, "rel#ENC-TSK-A01#relates-to#ENC-ISS-B01")
    (q, kw), = _queries(tx)
    assert q == ("MATCH (s:Task {record_id: $source_id})-[r:RELATED_TO {source_id: $source_id, target_id: $target_id}]->"
                 "(t:Issue {record_id: $target_id}) DELETE r")
    assert (kw["source_id"], kw["target_id"]) == ("ENC-TSK-A01", "ENC-ISS-B01")
    tx2 = MagicMock()
    lf._delete_relationship_edge(tx2, "rel#LEGACYFLAT#relates-to#ENC-ISS-B01")
    (q2, _), = _queries(tx2)
    assert q2.startswith("MATCH (s {record_id: $source_id})-[r:RELATED_TO") and "(t:Issue {record_id: $target_id})" in q2


def test_the_upsert_and_the_delete_use_one_label_per_end_and_it_is_the_one_the_placeholder_gets():
    lf = _lf()
    tx = MagicMock()
    lf._upsert_relationship_edge(tx, dict(REC))
    placeholders = [q for q, _ in _queries(tx) if "is_placeholder = true" in q]
    assert [re.search(r"MERGE \(n:(\w+) ", q).group(1) for q in placeholders] == ["Task", "Issue"]
    assert re.findall(r"\((?:s|t):(\w+) ", _edge_query(tx)) == ["Task", "Issue"]


def test_every_prefix_label_is_an_identifier_the_label_helper_can_inline():
    lf = _lf()
    for label in set(lf.ID_PREFIX_TO_LABEL.values()) | {"Document", "Component", "AgentCredential"}:
        assert re.fullmatch(r"[A-Za-z]+", label), label
    assert lf._edge_end_label("") == ""
    assert lf._edge_end_label("ENC-TSK-A01") == ":Task"
    assert lf._edge_end_label("comp-foo") == ":Component"
    assert lf._edge_end_label("DOC-ABC") == ":Document"
    assert lf._edge_end_label("x'; DROP") == ""


def test_a_differing_label_goes_to_the_inferred_label_node_only():
    """Behaviour on a fake graph: a real node of ANOTHER label holds the id; the placeholder of the inferred label is created.
    Before: both match. After: only the inferred label's node. Edges are never dropped (the inferred-label node always exists)."""
    lf = _lf()
    nodes = [("Issue", "ENC-TSK-A01"), ("Task", "ENC-TSK-A01"), ("Issue", "ENC-ISS-B01")]  # a foreign-label node carries a Task id

    def matches(pattern_label, rid):
        return [n for n in nodes if n[1] == rid and (pattern_label is None or n[0] == pattern_label)]
    tx = MagicMock()
    lf._upsert_relationship_edge(tx, dict(REC))
    q = _edge_query(tx)
    s_label = re.search(r"\(s(?::(\w+))? ", q).group(1)
    after = matches(s_label, "ENC-TSK-A01")
    before = matches(None, "ENC-TSK-A01")
    assert before == [("Issue", "ENC-TSK-A01"), ("Task", "ENC-TSK-A01")]  # today: both nodes get the edge
    assert after == [("Task", "ENC-TSK-A01")]  # after: the inferred-label node only, and it exists


def test_an_id_with_no_inferable_label_never_gets_a_guessed_one_and_the_write_still_happens():
    """The census found ids no prefix explains. Whatever their shape, the edge is still written, label-less on that end, never Task."""
    lf = _lf()
    for odd in ("ENC-XYZ-A01", "NODASHES", "ENC--A01", "T85-0O"):
        assert lf._infer_label_from_id(odd) == "", odd
        tx = MagicMock()
        lf._upsert_relationship_edge(tx, dict(REC, source_id=odd))
        q = _edge_query(tx)  # the MERGE ran: the write was not skipped
        assert "(s {record_id: $source_id})" in q and "s:Task" not in q, (odd, q)
        tx2 = MagicMock()
        lf._delete_relationship_edge(tx2, f"rel#{odd}#relates-to#ENC-ISS-B01")
        (q2, _), = _queries(tx2)
        assert q2.startswith("MATCH (s {record_id: $source_id})"), (odd, q2)
