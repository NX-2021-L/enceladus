"""Tests for component_ownership_store (ENC-TSK-U25-0C, 0D). No network, no AWS:
DynamoDB is an in-memory fake and GitHub is a fake transport."""

import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))

from boto3.dynamodb.types import TypeDeserializer, TypeSerializer  # noqa: E402

import component_ownership as co  # noqa: E402
import component_ownership_store as store  # noqa: E402

T = "component-registry"
R = "NX-2021-L/enceladus"


class ConditionFailed(Exception):
    pass


class FakeDdb:
    """The three calls the store and its callers use, with the three conditions it writes."""

    def __init__(self, rows=()):
        self.items = {}
        self.reads = []
        for row in rows:
            self.seed(row)

    def seed(self, row):
        s = TypeSerializer()
        self.items[row["component_id"]] = {k: s.serialize(v) for k, v in row.items()}

    def row(self, key):
        d = TypeDeserializer()
        return {k: d.deserialize(v) for k, v in self.items[key].items()} if key in self.items else None

    def get_item(self, TableName, Key, ConsistentRead=False):
        assert TableName == T
        self.reads.append(("get", Key["component_id"]["S"], ConsistentRead))
        item = self.items.get(Key["component_id"]["S"])
        return {"Item": item} if item else {}

    def scan(self, TableName, ConsistentRead=False, ExclusiveStartKey=None):
        assert TableName == T
        self.reads.append(("scan", None, ConsistentRead))
        keys = sorted(self.items)
        start = keys.index(ExclusiveStartKey) + 1 if ExclusiveStartKey else 0
        page = keys[start:start + 2]  # small pages: the caller must follow them
        out = {"Items": [self.items[k] for k in page]}
        if start + 2 < len(keys):
            out["LastEvaluatedKey"] = page[-1]
        return out

    def transact_write_items(self, TransactItems):
        puts = [t["Put"] for t in TransactItems]
        for put in puts:
            old = self.items.get(put["Item"]["component_id"]["S"])
            expr = put.get("ConditionExpression")
            values = put.get("ExpressionAttributeValues", {})
            if expr == "attribute_not_exists(component_id)":
                ok = old is None
            elif expr == "manifest_hash = :read_hash":
                ok = old is not None and old["manifest_hash"] == values[":read_hash"]
            elif expr == "#v = :read_version":
                assert put["ExpressionAttributeNames"] == {"#v": "version"}
                ok = old is not None and old["version"] == values[":read_version"]
            else:
                raise AssertionError(f"unexpected condition {expr!r}")
            if not ok:
                raise ConditionFailed(expr)
        for put in puts:
            self.items[put["Item"]["component_id"]["S"]] = put["Item"]


def component(cid, claims=None, **extra):
    row = {"component_id": cid, "project_id": "enceladus", "required_transition_type": "code", **extra}
    if claims is not None:
        row["ownership_claims"] = claims
    return row


def seeded():
    return FakeDdb([
        component("comp-a", [f"{R}:tools/**"]),
        component("comp-b", [f"{R}:docs/**"]),
        component("comp-legacy"),
        component("cprop-1", [f"{R}:frontend/**"], record_kind="proposal"),
        component("comp-gone", [f"{R}:gone/**"], lifecycle_status="archived"),
        {"component_id": f"ownership-companions#{R.lower()}", "record_kind": "companion_list", "repo": R,
         "version": 1, "entries": [{"path": "dict.json", "rule": "3.11", "added_by": "io", "added_at": "t0"}]},
    ])


class ManifestStoreTests(unittest.TestCase):
    def test_first_compile_is_from_a_consistent_scan(self):
        ddb = seeded()
        manifest = store.load_manifest(ddb, T, R)
        self.assertEqual([c["component_id"] for c in manifest["claims"]], ["comp-b", "comp-a"])
        self.assertEqual(manifest["companions"], ["dict.json"])
        self.assertNotIn("compiled_at", manifest)
        self.assertGreater(len([r for r in ddb.reads if r[0] == "scan"]), 1)
        self.assertTrue(all(consistent for _, _, consistent in ddb.reads))

    def test_a_stored_manifest_is_read_consistently_and_not_recompiled(self):
        ddb = seeded()
        first = store.load_manifest(ddb, T, R)
        changed = co.apply_changes(first, [{"component_id": "comp-c", "ownership_claims": [f"{R}:x/**"]}])
        ddb.transact_write_items(store.manifest_transact_items(first, changed, table=T, now="t1"))
        ddb.reads.clear()
        read = store.load_manifest(ddb, T, "nx-2021-l/ENCELADUS")
        self.assertEqual(read, {**changed, "compiled_at": "t1"})
        self.assertEqual(ddb.reads, [("get", f"ownership-manifest#{R.lower()}", True)])

    def test_nothing_changed_means_no_item(self):
        first = store.load_manifest(seeded(), T, R)
        same = co.apply_changes(first, [{"component_id": "comp-a", "ownership_claims": [f"{R}:tools/**"]}])
        self.assertEqual(store.manifest_transact_items(first, same), [])
        self.assertEqual(store.manifest_transact_items({**first, "compiled_at": "t"}, same), [])

    def test_the_conditions(self):
        first = store.load_manifest(seeded(), T, R)
        after = co.apply_changes(first, [{"component_id": "comp-a", "ownership_claims": []}])
        (item,) = store.manifest_transact_items(first, after, table=T)
        self.assertEqual(item["Put"]["ConditionExpression"], "attribute_not_exists(component_id)")
        self.assertIn("compiled_at", item["Put"]["Item"])
        self.assertNotIn("project_id", item["Put"]["Item"])
        self.assertNotIn("category", item["Put"]["Item"])
        stored = {**first, "compiled_at": "t"}
        (item,) = store.manifest_transact_items(stored, after, table=T)
        self.assertEqual(item["Put"]["ConditionExpression"], "manifest_hash = :read_hash")
        self.assertEqual(item["Put"]["ExpressionAttributeValues"], {":read_hash": {"S": first["manifest_hash"]}})

    def test_two_writers_who_read_the_same_state_cannot_both_succeed(self):
        ddb = seeded()
        for round_ in range(2):  # the row missing, then the row present
            with self.subTest(round=round_):
                read = store.load_manifest(ddb, T, R)
                one = co.apply_changes(read, [{"component_id": "comp-c", "ownership_claims": [f"{R}:c{round_}/**"]}])
                two = co.apply_changes(read, [{"component_id": "comp-d", "ownership_claims": [f"{R}:c{round_}/*"]}])
                ddb.transact_write_items(store.manifest_transact_items(read, one, table=T))
                with self.assertRaises(ConditionFailed):
                    ddb.transact_write_items(store.manifest_transact_items(read, two, table=T))

    def test_table_name_comes_from_the_argument_or_the_functions_variable(self):
        first = store.load_manifest(seeded(), T, R)
        after = co.apply_changes(first, [{"component_id": "comp-a", "ownership_claims": []}])
        with mock.patch.dict(os.environ, {"COMPONENTS_TABLE": "component-registry-gamma"}):
            self.assertEqual(store.manifest_transact_items(first, after)[0]["Put"]["TableName"],
                             "component-registry-gamma")
            self.assertEqual(store.manifest_transact_items(first, after, table=T)[0]["Put"]["TableName"], T)

    def test_is_ownership_row(self):
        self.assertTrue(store.is_ownership_row({"record_kind": "ownership_manifest"}))
        self.assertTrue(store.is_ownership_row({"record_kind": {"S": "companion_list"}}))
        for other in ({"record_kind": "proposal"}, {"record_kind": {"S": "proposal"}}, {}, None):
            self.assertFalse(store.is_ownership_row(other))


class CompanionStoreTests(unittest.TestCase):
    def test_a_missing_list_is_version_zero(self):
        read = store.load_companions(FakeDdb(), T, R)
        self.assertEqual((read["version"], read["entries"]), (0, []))

    def test_replace_keeps_who_added_an_unchanged_entry(self):
        ddb = seeded()
        before = store.load_companions(ddb, T, R)
        items = store.companion_transact_items(
            before, [{"path": "dict.json", "rule": "3.11"}, {"path": "b.md", "rule": "r"}], "io2", "t2", table=T)
        self.assertEqual(items[0]["Put"]["ConditionExpression"], "#v = :read_version")
        ddb.transact_write_items(items)
        after = store.load_companions(ddb, T, R)
        self.assertEqual(after["version"], 2)
        self.assertEqual(after["entries"], [
            {"path": "b.md", "rule": "r", "added_by": "io2", "added_at": "t2"},
            {"path": "dict.json", "rule": "3.11", "added_by": "io", "added_at": "t0"},
        ])
        with self.assertRaises(ConditionFailed):  # a second writer on version 1
            ddb.transact_write_items(store.companion_transact_items(before, [], "x", "t3", table=T))

    def test_first_write_and_no_change(self):
        ddb = FakeDdb()
        before = store.load_companions(ddb, T, R)
        items = store.companion_transact_items(before, [{"path": "d", "rule": "r"}], "io", "t", table=T)
        self.assertEqual(items[0]["Put"]["ConditionExpression"], "attribute_not_exists(component_id)")
        ddb.transact_write_items(items)
        self.assertEqual(
            store.companion_transact_items(store.load_companions(ddb, T, R), [{"path": "d", "rule": "r"}], "y", "u"),
            [])

    def test_a_refused_entry_writes_nothing(self):
        before = store.load_companions(FakeDdb(), T, R)
        with self.assertRaises(store.CompanionError) as caught:
            store.companion_transact_items(before, [{"path": "docs/**", "rule": "r"}], "io", "t")
        self.assertEqual(caught.exception.code, "CLAIM_SYNTAX")

    def test_the_manifest_follows_the_list_in_one_transaction(self):
        ddb = seeded()
        before = store.load_companions(ddb, T, R)
        manifest = store.load_manifest(ddb, T, R)
        entries = [{"path": "other.json", "rule": "r"}]
        items = (store.companion_transact_items(before, entries, "io", "t", table=T)
                 + store.manifest_transact_items(manifest, co.with_companions(manifest, entries), table=T))
        self.assertEqual(len(items), 2)
        ddb.transact_write_items(items)
        self.assertEqual(store.load_manifest(ddb, T, R)["companions"], ["other.json"])


COMMIT_1, COMMIT_2, TREE = "1" * 40, "2" * 40, "a" * 40
ENTRIES = [
    {"path": "src", "type": "tree"},
    {"path": "src/a.py", "type": "blob", "mode": "100644"},
    {"path": "link", "type": "blob", "mode": "120000"},
    {"path": "vendor/mod", "type": "commit", "mode": "160000"},
]


class Transport:
    def __init__(self, commit=COMMIT_1, tree=None, status=200):
        self.commit, self.status, self.paths = commit, status, []
        self.tree = {"tree": ENTRIES, "truncated": False} if tree is None else tree

    def __call__(self, path):
        self.paths.append(path)
        if "/git/trees/" in path:
            return self.status, self.tree
        return self.status, {"sha": self.commit, "commit": {"tree": {"sha": TREE}}}


class TrackedFilesTests(unittest.TestCase):
    def setUp(self):
        store._tree_cache.clear()

    def test_blobs_links_and_submodules(self):
        transport = Transport()
        out = store.list_tracked_files(R, "v4/main", transport)
        self.assertEqual(out, {"commit": COMMIT_1, "files": ["link", "src/a.py", "vendor/mod"]})
        self.assertEqual(transport.paths, [
            f"/repos/{R}/commits/v4/main", f"/repos/{R}/git/trees/{TREE}?recursive=1"])

    def test_no_ref_is_the_default_branch_and_refs_are_quoted(self):
        transport = Transport()
        store.list_tracked_files(R, None, transport)
        store.list_tracked_files(R, "a b?c", transport)
        self.assertIn(f"/repos/{R}/commits/HEAD", transport.paths)
        self.assertIn(f"/repos/{R}/commits/a%20b%3Fc", transport.paths)

    def test_the_tree_is_cached_by_repository_and_commit(self):
        transport = Transport()
        store.list_tracked_files(R, "v4/main", transport)
        store.list_tracked_files(R, "v4/main", transport)
        self.assertEqual(sum("/git/trees/" in p for p in transport.paths), 1)
        moved = Transport(commit=COMMIT_2, tree={"tree": [], "truncated": False})
        self.assertEqual(store.list_tracked_files(R, "v4/main", moved)["files"], [])
        self.assertEqual(sum("/git/trees/" in p for p in moved.paths), 1)

    def test_the_cache_is_small(self):
        for i in range(store._TREE_CACHE_MAX + 3):
            store.list_tracked_files(R, "m", Transport(commit=f"{i:040x}"))
        self.assertEqual(len(store._tree_cache), store._TREE_CACHE_MAX)

    def test_unavailable(self):
        def boom(path):
            raise TimeoutError("slow")

        cases = {
            "truncated": Transport(tree={"tree": ENTRIES, "truncated": True}),
            "no truncated flag": Transport(tree={"tree": ENTRIES}),
            "not found": Transport(status=404),
            "no sha": lambda path: (200, {}),
            "commit is not a map": lambda path: (200, {"sha": COMMIT_1, "commit": "x"}),
            "entry without a path": Transport(tree={"tree": [{"type": "blob"}], "truncated": False}),
            "entry is not a map": Transport(tree={"tree": ["x"], "truncated": False}),
            "not a map": lambda path: (200, []),
            "transport error": boom,
        }
        for name, transport in cases.items():
            with self.subTest(name):
                store._tree_cache.clear()
                with self.assertRaises(store.TreeUnavailable):
                    store.list_tracked_files(R, "m", transport)
                self.assertEqual(len(store._tree_cache), 0)

    def test_a_bad_repository_name_reaches_no_transport(self):
        for repo in ("", "noslash", "a/b/c", "../x", "o/r?x=1"):
            transport = Transport()
            with self.subTest(repo=repo), self.assertRaises(store.TreeUnavailable):
                store.list_tracked_files(repo, "m", transport)
            self.assertEqual(transport.paths, [])

    def test_the_real_transport_mints_for_one_repository_read_only(self):
        from enceladus_shared import github_app_auth

        with mock.patch.dict(sys.modules, {"github_app_auth": None}), \
                mock.patch.object(github_app_auth, "github_request", return_value=(200, {})) as request:
            store.github_transport("config", "NX-2021-L/Enceladus")("/repos/x")
        args, kwargs = request.call_args
        self.assertEqual(args, ("config", "GET", "/repos/x"))
        self.assertEqual(kwargs["scope"], {"repositories": ["enceladus"], "permissions": {"contents": "read"}})
        self.assertIsNotNone(github_app_auth.normalize_scope(kwargs["scope"]))


if __name__ == "__main__":
    unittest.main()
