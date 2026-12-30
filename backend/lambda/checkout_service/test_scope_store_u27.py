"""ENC-TSK-U27-0A and 0H (reading side): the mode row, the manifest row and the change set.

Build contract DOC-BAB9E188BDBD sections 4 and 6: the base that is chosen, renames, the
300-file case, AT-11 end to end and the reading side of AT-12. GitHub is a small in-memory
repository that answers the REST routes the reader uses; DynamoDB is a fake that has
GetItem and nothing else. No AWS, no network.

Run: python3 -m pytest test_scope_store_u27.py -q
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from urllib.parse import unquote

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import scope_store as ss  # noqa: E402
import scope_verdict as sv  # noqa: E402
import component_ownership as co  # noqa: E402  (on sys.path once the modules are imported)

REPO = "example-org/example-repo"
TABLE = "component-registry"


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


class FakeDdb:
    """GetItem only: the checkout role has no Scan on the registry table."""

    def __init__(self, *rows, error=None):
        from boto3.dynamodb.types import TypeSerializer

        serializer = TypeSerializer()
        self.items = {r["component_id"]: {k: serializer.serialize(v) for k, v in r.items()} for r in rows}
        self.error = error
        self.calls = []

    def get_item(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        item = self.items.get(kwargs["Key"]["component_id"]["S"])
        return {"Item": item} if item else {}


class FakeGitHub:
    """A repository of commits, each with a whole tree: path -> (mode, object sha)."""

    def __init__(self, default_branch="main"):
        self.default_branch = default_branch
        self.commits = {}  # sha -> (parents, tree)
        self.refs = {}
        self.calls = []
        self.answers = {}  # path without query -> (status, body) that replaces the real one
        self.truncated = False

    # -- building -----------------------------------------------------------

    def commit(self, *parents, changes=None, ref=None):
        tree = dict(self.commits[parents[0]][1]) if parents else {}
        for path, value in (changes or {}).items():
            if value is None:
                del tree[path]
                continue
            mode, content = value if isinstance(value, tuple) else ("100644", value)
            tree[path] = (mode, hashlib.sha1(content.encode()).hexdigest())
        sha = f"{len(self.commits) + 1:040x}"
        self.commits[sha] = (list(parents), tree)
        if ref:
            self.refs[ref] = sha
        return sha

    # -- reading ------------------------------------------------------------

    def _ancestors(self, sha):
        seen, stack = set(), [sha]
        while stack:
            current = stack.pop()
            if current not in seen:
                seen.add(current)
                stack.extend(self.commits[current][0])
        return seen

    def _resolve(self, ref):
        if ref in self.refs:
            return self.refs[ref]
        found = [s for s in self.commits if s.startswith(ref)]
        return found[0] if len(found) == 1 else None

    def _files(self, old, new):
        removed = {p: old[p][1] for p in set(old) - set(new)}
        files = []
        for path in sorted(set(new) - set(old)):
            source = next((p for p, blob in sorted(removed.items()) if blob == new[path][1]), None)
            if source:
                del removed[source]
                files.append({"filename": path, "previous_filename": source, "status": "renamed"})
            else:
                files.append({"filename": path, "status": "added"})
        files += [{"filename": p, "status": "removed"} for p in removed]
        files += [{"filename": p, "status": "modified"} for p in set(old) & set(new) if old[p] != new[p]]
        return files

    def _compare(self, spec):
        base_ref, head_ref = spec.split("...")
        base, head = self._resolve(unquote(base_ref)), self._resolve(head_ref)
        if not base or not head:
            return 404, {"message": "Not Found"}
        ours, theirs = self._ancestors(head), self._ancestors(base)
        merge_base = max(ours & theirs, key=lambda s: int(s, 16))
        files = self._files(self.commits[merge_base][1], self.commits[head][1])
        return 200, {
            "ahead_by": len(ours - theirs),
            "behind_by": len(theirs - ours),
            "merge_base_commit": {"sha": merge_base},
            "files": files[: ss.COMPARE_FILE_LIMIT],
        }

    def __call__(self, path):
        self.calls.append(path)
        root = f"/repos/{REPO}"
        assert path.startswith(root), path
        route = path[len(root):].split("?")[0]
        if route in self.answers:
            return self.answers[route]
        if route == "":
            return 200, {"default_branch": self.default_branch}
        if route.startswith("/compare/"):
            return self._compare(route[len("/compare/"):])
        if route.startswith("/commits/"):
            sha = self._resolve(route[len("/commits/"):])
            return (200, {"sha": sha}) if sha else (404, {})
        if route.startswith("/git/commits/"):
            sha = route[len("/git/commits/"):]
            if sha not in self.commits:
                return 404, {}
            return 200, {"sha": sha, "tree": {"sha": "f" + sha[1:]},
                         "parents": [{"sha": p} for p in self.commits[sha][0]]}
        if route.startswith("/git/trees/"):
            sha = "0" + route[len("/git/trees/") + 1:]
            tree = self.commits[sha][1]
            folders = {p.rsplit("/", 1)[0] for p in tree if "/" in p}
            entries = [{"path": f, "mode": "040000", "type": "tree", "sha": "d" * 40} for f in folders]
            entries += [{"path": p, "mode": m, "type": "commit" if m == "160000" else "blob", "sha": s}
                        for p, (m, s) in tree.items()]
            return 200, {"tree": entries, "truncated": self.truncated}
        raise AssertionError(f"unknown route {path}")


def github_with_branches():
    """main, then the working branch v4/main two commits further, then one task commit."""
    gh = FakeGitHub()
    start = gh.commit(changes={"keep.py": "k", "old.py": "o", "edit.py": "e1", "drop.py": "d", "run.sh": "r"}, ref="main")
    working = gh.commit(gh.commit(start, changes={"w1.py": "1"}), changes={"w2.py": "2"}, ref="v4/main")
    head = gh.commit(working, changes={
        "old.py": None, "new/name.py": "o", "edit.py": "e2", "drop.py": None, "added.py": "a",
        "run.sh": ("100755", "r"),
    })
    return gh, start, working, head


TASK_PATHS = ["added.py", "drop.py", "edit.py", "new/name.py", "old.py", "run.sh"]


def read(gh, head, **kwargs):
    kwargs.setdefault("default_ref", "v4/main")
    return ss.read_change_set(gh, REPO, head, **kwargs)


def unavailable(gh, head, **kwargs):
    with pytest.raises(ss.ScopeUnavailable) as caught:
        read(gh, head, **kwargs)
    return caught.value.reason


# ---------------------------------------------------------------------------
# The mode row (R4.6) and AT-12, reading side
# ---------------------------------------------------------------------------


def mode_row(**fields):
    return {"component_id": f"ownership-mode#{REPO}", "record_kind": "scope_mode", "repo": REPO,
            "mode": "enforce", "stage": "B", "version": 4, "updated_at": "t", "updated_by": "io", **fields}


def test_mode_row():
    ddb = FakeDdb(mode_row())
    assert ss.load_mode(ddb, TABLE, REPO.upper()) == {"repo": REPO, "mode": "enforce", "stage": "B", "version": 4}
    assert type(ss.load_mode(ddb, TABLE, REPO)["version"]) is int
    assert ddb.calls[0] == {"TableName": TABLE, "Key": {"component_id": {"S": f"ownership-mode#{REPO}"}},
                            "ConsistentRead": True}


def test_at12_an_unset_mode_is_observe():
    ddb = FakeDdb()
    assert ss.load_mode(ddb, TABLE, REPO) == {"repo": REPO, "mode": "observe", "stage": "A", "version": 0}
    assert ss.load_mode(ddb, TABLE, ss.NO_REPO)["mode"] == "observe"
    assert ddb.calls[-1]["Key"] == {"component_id": {"S": "ownership-mode#*"}}


@pytest.mark.parametrize("fields", [
    {"mode": "Enforce"}, {"mode": "refuse"}, {"mode": ""}, {"stage": "C"}, {"stage": None}, {"version": "soon"},
    {"mode": ["enforce"]},
])
def test_an_unknown_value_reads_as_observe(fields):
    assert ss.load_mode(FakeDdb(mode_row(**fields)), TABLE, REPO) == {
        "repo": REPO, "mode": "observe", "stage": "A", "version": 0}


@pytest.mark.parametrize("error", [RuntimeError("AccessDenied"), TimeoutError(), KeyError("x")])
def test_an_unreadable_mode_row_reads_as_observe(error, caplog):
    assert ss.load_mode(FakeDdb(error=error), TABLE, REPO)["mode"] == "observe"
    assert "[SCOPE] error=mode_unreadable" in caplog.text
    assert ss.load_mode(None, TABLE, REPO)["mode"] == "observe"


def test_a_task_in_work_at_the_switch_reads_observe_until_the_exemption_ends():
    """BRD R5.2, ENC-TSK-U28-0E."""
    since, end = datetime(2027, 1, 1, tzinfo=timezone.utc), datetime(2027, 1, 15, tzinfo=timezone.utc)
    ddb = FakeDdb(mode_row(exempt_tasks=["ENC-TSK-1"], enforce_since="2027-01-01T00:00:00Z",
                           exempt_until="2027-01-15T00:00:00Z"))
    during = ss.load_mode(ddb, TABLE, REPO, "ENC-TSK-1", now=since)
    assert during == {"repo": REPO, "mode": "observe", "stage": "B", "version": 4, "exempt_until": "2027-01-15T00:00:00Z"}
    refuses = {"repo": REPO, "mode": "enforce", "stage": "B", "version": 4}
    assert ss.load_mode(ddb, TABLE, REPO, "ENC-TSK-1", now=end) == refuses
    assert ss.load_mode(ddb, TABLE, REPO, "ENC-TSK-1", "2027-01-02T00:00:00Z", since) == refuses  # closed since, and reopened
    assert ss.load_mode(ddb, TABLE, REPO, "ENC-TSK-2", now=since) == ss.load_mode(ddb, TABLE, REPO) == refuses


def test_the_off_mode_is_read():
    assert ss.load_mode(FakeDdb(mode_row(mode="off", stage="A")), TABLE, REPO)["mode"] == "off"


# ---------------------------------------------------------------------------
# The manifest row
# ---------------------------------------------------------------------------


def manifest_row(*claims, companions=()):
    rows = [{"component_id": cid, "ownership_claims": [f"{REPO}:{c}"]} for cid, c in claims]
    return {**co.compile_manifest(REPO, rows, list(companions)), "compiled_at": "t"}


def test_manifest_row():
    stored = manifest_row(("comp-a", "a/**"), ("comp-b", "*"), companions=["dict.json"])
    ddb = FakeDdb(stored)
    manifest = ss.load_manifest(ddb, TABLE, REPO)
    assert manifest["claims"] == stored["claims"] and manifest["companions"] == ["dict.json"]
    assert manifest["manifest_hash"] == stored["manifest_hash"]
    assert [c["Key"]["component_id"]["S"] for c in ddb.calls] == [f"ownership-manifest#{REPO}"]


def test_a_missing_manifest_row_is_an_empty_manifest_with_a_null_hash():
    manifest = ss.load_manifest(FakeDdb(), TABLE, REPO)
    assert (manifest["claims"], manifest["companions"], manifest["manifest_hash"]) == ([], [], None)


def test_an_unreadable_manifest_row_is_unavailable_and_not_empty():
    with pytest.raises(ss.ScopeUnavailable) as caught:
        ss.load_manifest(FakeDdb(error=RuntimeError("AccessDenied")), TABLE, REPO)
    assert caught.value.reason == "manifest_unreadable:RuntimeError"


# ---------------------------------------------------------------------------
# The change set (R4.2)
# ---------------------------------------------------------------------------


def test_the_nearer_base_is_chosen_and_every_kind_of_change_is_listed():
    gh, _, working, head = github_with_branches()
    changes = read(gh, head)
    assert changes == {"repo": REPO, "head": head, "merge_base": working, "base_ref": "v4/main", "ahead_by": 1,
                       "paths": TASK_PATHS, "method": "compare"}
    # the repository, the working branch read whole, the default branch only measured
    assert gh.calls == [f"/repos/{REPO}", f"/repos/{REPO}/compare/v4/main...{head}",
                        f"/repos/{REPO}/compare/main...{head}?per_page=1"]


def test_a_rename_gives_both_paths():
    gh, *_, head = github_with_branches()
    paths = read(gh, head)["paths"]
    assert "old.py" in paths and "new/name.py" in paths


def test_only_a_rename_contributes_its_old_path():
    gh, *_, head = github_with_branches()
    base = gh.refs["v4/main"]
    gh.answers[f"/compare/v4/main...{head}"] = (200, {
        "ahead_by": 1, "merge_base_commit": {"sha": base},
        "files": [{"filename": "copy.py", "previous_filename": "source.py", "status": "copied"}],
    })
    assert read(gh, head)["paths"] == ["copy.py"]


def test_the_default_branch_wins_when_head_is_nearer_to_it():
    gh, start, _, _ = github_with_branches()
    promoted = gh.commit(start, changes={"only_main.py": "m"}, ref="main")  # v4/main does not have it
    hotfix = gh.commit(promoted, changes={"fix.py": "f"})
    changes = read(gh, hotfix)
    assert (changes["base_ref"], changes["merge_base"], changes["ahead_by"]) == ("main", promoted, 1)
    assert changes["paths"] == ["fix.py"]
    # measured with a short commit list, then read from the merge base that was measured
    assert gh.calls[-2:] == [f"/repos/{REPO}/compare/main...{hotfix}?per_page=1",
                             f"/repos/{REPO}/compare/{promoted}...{hotfix}"]


def test_a_tie_goes_to_default_ref():
    gh = FakeGitHub()
    start = gh.commit(changes={"a.py": "1"}, ref="main")
    gh.refs["v4/main"] = start
    head = gh.commit(start, changes={"a.py": "2"})
    assert read(gh, head)["base_ref"] == "v4/main"


def test_without_a_default_ref_only_the_default_branch_is_asked():
    gh, start, _, head = github_with_branches()
    changes = read(gh, head, default_ref=None)
    assert (changes["base_ref"], changes["ahead_by"], changes["merge_base"]) == ("main", 3, start)
    assert changes["paths"] == sorted(TASK_PATHS + ["w1.py", "w2.py"])
    assert len(gh.calls) == 2


def test_a_ref_the_repository_does_not_have_is_passed_over():
    gh, _, _, head = github_with_branches()
    assert read(gh, head, default_ref="gone")["base_ref"] == "main"
    gh.default_branch = "also-gone"
    assert unavailable(gh, head, default_ref="gone") == "compare:404"


def test_a_ref_that_cannot_be_compared_is_not_passed_over():
    gh, _, _, head = github_with_branches()
    gh.answers[f"/compare/v4/main...{head}"] = (502, {})
    assert unavailable(gh, head) == "compare:502"


def test_a_head_already_on_the_base_is_judged_alone():
    gh, _, working, _ = github_with_branches()
    changes = read(gh, working)
    assert (changes["ahead_by"], changes["paths"]) == (0, ["w2.py"])
    assert changes["merge_base"] == gh.commits[working][0][0]


def test_a_merge_commit_on_the_base_is_judged_against_its_first_parent():
    gh, start, working, head = github_with_branches()
    merge = gh.commit(working, head, changes={**{p: None for p in ("old.py", "drop.py")},
                                              "new/name.py": "o", "edit.py": "e2", "added.py": "a",
                                              "run.sh": ("100755", "r")}, ref="v4/main")
    changes = read(gh, merge)
    assert (changes["merge_base"], changes["ahead_by"], changes["paths"]) == (working, 0, TASK_PATHS)


def test_a_commit_without_a_parent_lists_its_whole_tree():
    gh = FakeGitHub()
    root = gh.commit(changes={"a.py": "1", "b/c.py": "2"}, ref="main")
    changes = read(gh, root, default_ref=None)
    assert (changes["merge_base"], changes["paths"], changes["method"]) == (None, ["a.py", "b/c.py"], "trees")


def test_a_pull_request_uses_its_own_base():
    gh, _, working, head = github_with_branches()
    moved = gh.commit(working, changes={"other.py": "x"}, ref="v4/main")
    changes = read(gh, head, base=working)
    assert (changes["base_ref"], changes["merge_base"], changes["paths"]) == (working, working, TASK_PATHS)
    assert gh.calls == [f"/repos/{REPO}/compare/{working}...{head}"]
    assert moved not in "".join(gh.calls)


def test_a_given_default_branch_saves_the_repository_call():
    gh, *_, head = github_with_branches()
    read(gh, head, default_branch="main")
    assert f"/repos/{REPO}" not in gh.calls


def test_a_short_head_is_resolved():
    gh = FakeGitHub()
    start = gh.commit(changes={"a.py": "1"}, ref="main")
    head = f"{0xabc1234:07x}" + "0" * 33
    gh.commits[head] = ([start], {**gh.commits[start][1], "b.py": ("100644", "2" * 40)})
    changes = read(gh, head[:9].upper(), default_ref=None)
    assert (changes["head"], changes["paths"]) == (head, ["b.py"])


# ---------------------------------------------------------------------------
# A list that may be cut is never judged
# ---------------------------------------------------------------------------


def big_change(count):
    gh = FakeGitHub()
    start = gh.commit(changes={"gone.py": "g", "stays.py": "s", "mode.sh": "m", "vendor/sub": ("160000", "1")},
                      ref="main")
    changes = {f"pkg/f{n:04d}.py": str(n) for n in range(count - 3)}
    changes.update({"gone.py": None, "mode.sh": ("100755", "m"), "vendor/sub": ("160000", "2")})
    head = gh.commit(start, changes=changes)
    expected = sorted(changes)
    assert len(expected) == count
    return gh, start, head, expected


@pytest.mark.parametrize("count", [301, 305, 1200])
def test_more_than_300_files_are_read_from_the_two_trees(count):
    gh, start, head, expected = big_change(count)
    listed = gh(f"/repos/{REPO}/compare/{start}...{head}")[1]["files"]
    assert len(listed) == 300  # GitHub's list is cut
    changes = read(gh, head, default_ref=None)
    assert changes["paths"] == expected and changes["method"] == "trees" and changes["merge_base"] == start
    assert [c for c in gh.calls if "recursive=1" in c] and "stays.py" not in changes["paths"]


def test_exactly_300_files_may_be_cut_and_299_may_not():
    gh, _, head, expected = big_change(300)
    assert read(gh, head, default_ref=None)["method"] == "trees"
    gh, _, head, expected = big_change(299)
    changes = read(gh, head, default_ref=None)
    assert changes["method"] == "compare" and changes["paths"] == expected


def test_a_truncated_tree_makes_the_change_set_unavailable():
    gh, _, head, _ = big_change(301)
    gh.truncated = True
    assert unavailable(gh, head, default_ref=None) == "tree:truncated"


# ---------------------------------------------------------------------------
# Unavailable
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("answer,reason", [
    ((500, {}), "compare:500"),
    ((403, {"message": "rate limit"}), "compare:403"),
    ((200, []), "compare:200"),
    ((200, {"files": []}), "compare:malformed"),
    ((200, {"ahead_by": 1, "files": []}), "compare:no_sha"),
    ((200, {"ahead_by": 1, "merge_base_commit": {"sha": "a" * 40}}), "compare:no_file_list"),
    ((200, {"ahead_by": 1, "merge_base_commit": {"sha": "a" * 40}, "files": [{}]}), "compare:malformed_file"),
    ((200, {"ahead_by": 1, "merge_base_commit": {"sha": "a" * 40},
            "files": [{"filename": "b", "status": "renamed"}]}), "compare:rename_without_old_path"),
])
def test_a_bad_compare_answer(answer, reason):
    gh, *_, head = github_with_branches()
    gh.answers[f"/compare/v4/main...{head}"] = answer
    gh.answers[f"/compare/main...{head}"] = (404, {})
    assert unavailable(gh, head) == reason


def test_a_transport_that_raises():
    def broken(path):
        raise ConnectionError("no network")

    with pytest.raises(ss.ScopeUnavailable) as caught:
        ss.read_change_set(broken, REPO, "a" * 40)
    assert caught.value.reason == "transport:ConnectionError"


def test_no_request_is_made_after_the_deadline():
    gh, *_, head = github_with_branches()
    ticks = iter([0.0, 2.0, 6.0, 7.0])
    assert unavailable(gh, head, deadline=5.0, clock=lambda: next(ticks)) == "budget_spent"
    assert len(gh.calls) == 2


@pytest.mark.parametrize("repo,head,kwargs,reason", [
    ("example-org", "a" * 40, {}, "invalid_repo"),
    ("example-org/..", "a" * 40, {}, "invalid_repo"),
    ("example-org/repo/extra", "a" * 40, {}, "invalid_repo"),
    (REPO, "main", {}, "invalid_head"),
    (REPO, "a" * 40 + "?x=1", {}, "invalid_head"),
    (REPO, "a" * 40, {"base": "../../../orgs/x"}, "invalid_base"),
    (REPO, "a" * 40, {"base": "v4/main?per_page=1"}, "invalid_base"),
    (REPO, "a" * 40, {"base": "a b"}, "invalid_base"),
])
def test_a_name_that_could_change_the_request_is_refused(repo, head, kwargs, reason):
    gh = FakeGitHub()
    with pytest.raises(ss.ScopeUnavailable) as caught:
        ss.read_change_set(gh, repo, head, **kwargs)
    assert caught.value.reason == reason and gh.calls == []


# ---------------------------------------------------------------------------
# AT-11 end to end: a second session, from the stored evidence alone
# ---------------------------------------------------------------------------


def stored_and_read_back(evidence):
    """Through DynamoDB's own types, as the task record holds it."""
    from boto3.dynamodb.types import TypeDeserializer, TypeSerializer

    return TypeDeserializer().deserialize(TypeSerializer().serialize(evidence))


def judge(gh, ddb, head, pinned, *, point, **read_kwargs):
    changes = read(gh, head, **read_kwargs)
    manifest = ss.load_manifest(ddb, TABLE, REPO)
    mode = ss.load_mode(ddb, TABLE, REPO)
    return sv.verdict(manifest, pinned, changes["paths"], repo=REPO, merge_base=changes["merge_base"],
                      head=changes["head"], stage=mode["stage"], tightness=point == "merged-main")


@pytest.mark.parametrize("point", ["committed", "merged-main"])
def test_at11_a_second_session_gets_the_same_result(point):
    gh, _, working, head = github_with_branches()
    ddb = FakeDdb(manifest_row(("comp-a", "*"), ("comp-b", "new/**")), mode_row(stage="B"))
    first = judge(gh, ddb, head, ["comp-b", "comp-a"], point=point)
    stored = stored_and_read_back(sv.evidence(first, point=point, mode="enforce", computed_at="then"))

    # later the branch is merged into v4/main and v4/main moves on
    gh.commit(gh.refs["v4/main"], head, changes={"later.py": "x"}, ref="v4/main")

    again = judge(gh, ddb, stored["head"], stored["pinned"], point=point, base=stored["merge_base"])
    repeated = sv.evidence(again, point=point, mode=stored["mode"], computed_at="now")
    assert stored["manifest_hash"] == ss.load_manifest(ddb, TABLE, REPO)["manifest_hash"]
    assert {**repeated, "computed_at": "then"} == stored
    assert again == first
    assert json.dumps(again) == json.dumps(first)
    assert (stored["merge_base"], stored["files"], stored["result"]) == (working, 6, "pass")


def test_at11_holds_for_a_commit_that_was_judged_alone():
    gh, _, working, _ = github_with_branches()  # v4/main already contains it
    ddb = FakeDdb(manifest_row(("comp-a", "*")))
    first = judge(gh, ddb, working, ["comp-a"], point="committed")
    assert (first["files"], first["merge_base"]) == (1, gh.commits[working][0][0])
    assert judge(gh, ddb, working, first["pinned"], point="committed", base=first["merge_base"]) == first


def test_at11_holds_for_a_change_over_300_files():
    gh, start, head, expected = big_change(450)
    ddb = FakeDdb(manifest_row(("comp-a", "pkg/**"), ("comp-b", "*"), ("comp-c", "vendor/**")))
    first = judge(gh, ddb, head, ["comp-a", "comp-b"], point="committed", default_ref=None)
    assert first["files"] == 450 and first["codes"] == [sv.SCOPE_OUTSIDE]
    assert first["detail"]["outside_paths"] == [{"path": "vendor/sub", "owner": "comp-c"}]
    again = judge(gh, ddb, head, first["pinned"], point="committed", base=first["merge_base"])
    assert again == first


def test_only_get_item_is_used_on_the_registry():
    ddb = FakeDdb()
    ss.load_mode(ddb, TABLE, REPO)
    ss.load_manifest(ddb, TABLE, REPO)
    assert len(ddb.calls) == 2 and not hasattr(ddb, "scan") and not hasattr(ddb, "query")
    with open(os.path.join(HERE, "scope_store.py"), encoding="utf-8") as handle:
        source = handle.read()
    for call in (".scan(", ".query(", ".put_item(", ".update_item(", ".delete_item(", "boto3.client"):
        assert call not in source
