"""ENC-TSK-T87-0F: FalkorDB stores an embedding as a vecf32 value, and list functions refuse it (size() answered "expected List, String, or
Null but was VecF32"). This lint reads every Cypher string of the six graph functions and fails on a list function, an index, a membership
test or a comprehension over an embedding, except the one Neo4j-only text that has a FalkorDB form of its own."""
import ast
import os
import re

LAMBDA = os.path.join(os.path.dirname(__file__), "..")
DIRS = ("graph_sync", "graph_query_api", "neo4j_backup", "prod_health_monitor", "titan_embedding_backfill", "graph_health_metrics")
BAD = [
    re.compile(r"\b(size|reduce|head|last|tail|reverse|range|any|all|none|single|length|sum|avg|min|max)\s*\(\s*[\w.`]*embedding\b", re.I),
    re.compile(r"[\w.`]*\bembedding\b\s*\["),
    re.compile(r"\bIN\s+[\w`]+\.embedding\b", re.I),
    re.compile(r"\[\s*\w+\s+IN\s+[\w.`]*embedding", re.I),
    re.compile(r"\bgds\.[\w.]*\(.*embedding", re.I),
]
# the pre-seam Neo4j text of the sheaf node read; on every other engine the statement is the one with $embedding_dim
NEO4J_ONLY = "CASE WHEN n.embedding IS NULL THEN 0 ELSE size(n.embedding) END AS embedding_dim"


def _strings():
    for d in DIRS:
        for name in sorted(os.listdir(os.path.join(LAMBDA, d))):
            if not name.endswith(".py") or name.startswith("test_"):
                continue
            path = os.path.join(LAMBDA, d, name)
            tree = ast.parse(open(path).read())
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str) and "embedding" in node.value:
                    yield f"{d}/{name}:{node.lineno}", node.value


def test_no_cypher_applies_a_list_function_to_an_embedding_except_the_neo4j_only_text():
    offenders, allowed = [], []
    for where, text in _strings():
        flat = re.sub(r"\s+", " ", text)
        if any(p.search(flat) for p in BAD):
            (allowed if NEO4J_ONLY in flat else offenders).append((where, flat[:120]))
    assert offenders == [], offenders
    assert len(allowed) == 1 and allowed[0][0].startswith("graph_query_api/lambda_function.py"), allowed   # exactly the one known text


def test_the_lint_bites():
    assert any(p.search("RETURN size(n.embedding) AS d") for p in BAD)
    assert any(p.search("WHERE 0.5 IN n.embedding") for p in BAD)
    assert any(p.search("RETURN [x IN n.embedding | x * 2]") for p in BAD)
    assert any(p.search("RETURN n.embedding[0]") for p in BAD)
    assert not any(p.search("WHERE n.embedding IS NOT NULL RETURN count(n.embedding) AS c") for p in BAD)   # IS NULL and count() are fine on a vecf32
