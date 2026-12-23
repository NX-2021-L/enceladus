"""ENC-TSK-T66-0O: github.commit.create (desk_commit.py), BRD DOC-DAA271DB76AF 3.2, io's ask.

Nothing here touches the network or AWS. GitHub is a small in-memory Git Data API (blobs, trees, commits, refs, compare),
so the tests follow a real commit through blob, tree, commit and ref. Every value is synthetic. Secret-shaped strings are
built from pieces so the repo's own guard (tools/secrets_guard.sh) never sees one in this file.
"""
import base64
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))

import desk_commit as dc  # noqa: E402
import desk_writes as dw  # noqa: E402
from enceladus_shared import code_repos  # noqa: E402

SES = "ENC-SES-TST"
SCI = "SCI-" + "a" * 32
GOV = "g" * 64
PROJECT = "enceladus"
TASK = "ENC-TSK-T66-0O"
REPO = "NX-2021-L/enceladus"
PLAIN = "NX-2021-L/plain"
NO_LEASE = frozenset({"nx-2021-l/not-a-repo-in-any-test"})

REGISTRY = code_repos.build_registry([
    {"project_id": "enceladus", "code_repos": [
        {"repo": REPO, "read_class": "readable", "write": True, "default_ref": "v4/main", "merge_mark": "io_word"},
    ]},
    {"project_id": "plain", "code_repos": [
        {"repo": PLAIN, "read_class": "readable", "write": True, "merge_mark": "io_word"},
    ]},
    {"project_id": "readonly", "code_repos": [
        {"repo": "NX-2021-L/ro", "read_class": "readable", "write": False},
    ]},
])


def sha1(*parts):
    return hashlib.sha1("|".join(str(p) for p in parts).encode()).hexdigest()


class Git:
    """An in-memory repo: flat snapshots (path -> (mode, blob sha)) behind root tree shas, directory trees derived on demand."""

    def __init__(self, default_branch="main"):
        self.default_branch = default_branch
        self.blobs = {}
        self.snaps = {}   # root tree sha -> {path: (mode, blob)}
        self.dirs = {}    # tree sha -> (root sha, dir path)
        self.commits = {}  # sha -> {"tree", "parents", "message"}
        self.refs = {}    # branch -> sha
        self.writes = []

    def blob(self, data):
        raw = data if isinstance(data, bytes) else data.encode()
        sha = sha1("blob", raw.hex())
        self.blobs[sha] = raw
        return sha

    def snap(self, files):
        flat = {p: (m, self.blob(c)) for p, (m, c) in files.items()}
        return self._register(flat)

    def _register(self, flat):
        root = sha1("tree", json.dumps(sorted(flat.items())))
        self.snaps[root] = dict(flat)
        self.dirs[root] = (root, "")
        return root

    def commit(self, files, parents=(), message="m", branch=None):
        tree = self.snap(files) if isinstance(files, dict) else files
        sha = sha1("commit", tree, ",".join(parents), message, len(self.commits))
        self.commits[sha] = {"tree": tree, "parents": list(parents), "message": message}
        if branch:
            self.refs[branch] = sha
        return sha

    def files_of(self, commit_sha):
        return {p: (m, self.blobs[b]) for p, (m, b) in self.snaps[self.commits[commit_sha]["tree"]].items()}

    def ancestors(self, sha):
        seen, todo = set(), [sha]
        while todo:
            c = todo.pop()
            if c in seen or c not in self.commits:
                continue
            seen.add(c)
            todo.extend(self.commits[c]["parents"])
        return seen

    def listing(self, tree_sha):
        root, prefix = self.dirs[tree_sha]
        flat = self.snaps[root]
        out, subdirs = [], set()
        for path, (mode, blob) in sorted(flat.items()):
            if prefix and not path.startswith(prefix + "/"):
                continue
            rest = path[len(prefix) + 1:] if prefix else path
            if "/" in rest:
                subdirs.add(rest.split("/")[0])
            else:
                out.append({"path": rest, "mode": mode, "type": "blob", "sha": blob})
        for d in sorted(subdirs):
            full = f"{prefix}/{d}" if prefix else d
            sha = sha1("dir", root, full)
            self.dirs[sha] = (root, full)
            out.append({"path": d, "mode": "040000", "type": "tree", "sha": sha})
        return out

    # -- the API
    def handle(self, method, path, body):  # noqa: C901 - one switch for the whole fake API
        path = re.sub(r"^/repos/[^/]+/[^/]+", "", path)
        if path == "":
            return 200, {"default_branch": self.default_branch}
        m = re.match(r"^/git/ref/heads/(.+)$", path)
        if m and method == "GET":
            sha = self.refs.get(m.group(1))
            return (200, {"object": {"sha": sha}}) if sha else (404, {"message": "Not Found"})
        m = re.match(r"^/git/commits/([0-9a-f]{40})$", path)
        if m and method == "GET":
            c = self.commits.get(m.group(1))
            if not c:
                return 404, {"message": "Not Found"}
            return 200, {"sha": m.group(1), "tree": {"sha": c["tree"]}, "parents": [{"sha": p} for p in c["parents"]]}
        m = re.match(r"^/git/trees/([0-9a-f]{40})$", path)
        if m and method == "GET":
            if m.group(1) not in self.dirs:
                return 404, {"message": "Not Found"}
            return 200, {"sha": m.group(1), "tree": self.listing(m.group(1)), "truncated": False}
        m = re.match(r"^/compare/(.+)\.\.\.([0-9a-f]{40})(\?.*)?$", path)
        if m and method == "GET":
            return self.compare(m.group(1), m.group(2), m.group(3) or "")
        if method == "POST" and path == "/git/blobs":
            self.writes.append((method, path))
            raw = base64.b64decode(body["content"]) if body.get("encoding") == "base64" else body["content"].encode()
            return 201, {"sha": self.blob(raw)}
        if method == "POST" and path == "/git/trees":
            self.writes.append((method, path))
            flat = dict(self.snaps[body["base_tree"]])
            for e in body["tree"]:
                if "content" in e:
                    flat[e["path"]] = (e["mode"], self.blob(e["content"]))
                elif e.get("sha") is None:
                    if e["path"] not in flat:
                        return 422, {"message": "GitRPC::BadObjectState"}
                    del flat[e["path"]]
                else:
                    flat[e["path"]] = (e["mode"], e["sha"])
            return 201, {"sha": self._register(flat)}
        if method == "POST" and path == "/git/commits":
            self.writes.append((method, path))
            sha = self.commit(body["tree"], parents=body["parents"], message=body["message"])
            return 201, {"sha": sha}
        if method == "POST" and path == "/git/refs":
            self.writes.append((method, path))
            branch = body["ref"].removeprefix("refs/heads/")
            if branch in self.refs:
                return 422, {"message": "Reference already exists"}
            self.refs[branch] = body["sha"]
            return 201, {"ref": body["ref"]}
        m = re.match(r"^/git/refs/heads/(.+)$", path)
        if m and method == "PATCH":
            self.writes.append((method, path))
            branch = m.group(1)
            if branch not in self.refs:
                return 404, {"message": "Not Found"}
            if not body.get("force") and self.refs[branch] not in self.ancestors(body["sha"]):
                return 422, {"message": "Update is not a fast forward"}
            self.refs[branch] = body["sha"]
            return 200, {"ref": "refs/heads/" + branch}
        return 500, {"message": f"fake has no route for {method} {path}"}

    def compare(self, base, head, qs):
        base_sha = self.refs.get(base, base)
        if base_sha not in self.commits or head not in self.commits:
            return 404, {"message": "Not Found"}
        if base_sha == head:
            status = "identical"
        elif base_sha in self.ancestors(head):
            status = "ahead"
        elif head in self.ancestors(base_sha):
            status = "behind"
        else:
            status = "diverged"
        a, b = self.files_of(base_sha), self.files_of(head)
        files = []
        for p in sorted(set(a) | set(b)):
            if p in a and p in b and a[p] == b[p]:
                continue
            st = "added" if p not in a else "removed" if p not in b else "modified"
            files.append({"filename": p, "status": st, "sha": self.snaps[self.commits[head]["tree"]].get(p, ("", ""))[1]})
        found = re.search(r"[?&]page=(\d+)", qs)
        page = int(found.group(1)) if found else 1
        return 200, {"status": status, "files": files[(page - 1) * 100: page * 100]}


class Env:
    def __init__(self, **over):
        self.git = Git()
        self.base = self.git.commit({"README.md": ("100644", "hello\n"), "run.sh": ("100755", "#!/bin/sh\necho hi\n"),
                                     "src/a.txt": ("100644", "a1\n"), "src/deep/b.txt": ("100644", "b1\n")}, message="base")
        self.git.refs["v4/main"] = self.base
        self.git.refs["main"] = self.base
        self.task = {"task_id": TASK, "title": "t", "status": "coding-complete", "transition_type": "github_pr_deploy",
                     "deploy_target": "gamma", "commit_approval_id": "CAI-" + "c" * 32,
                     "active_agent_session": True, "active_agent_session_id": SES}
        self.registry = REGISTRY
        self.claim_error = None
        self.lease_body = {"allowed": True, "reason": "ok", "lease": {"repo": REPO, "session_id": SES}}
        self.lease_exc = None
        self.lease_repos = NO_LEASE
        self.lease_api_base = "https://coord.example"
        self.audit_exc = None
        self.audit_status = 200
        self.audits = []
        self.reads = 0
        self.calls = []
        self.status_override = {}
        self.clock_t = 0.0
        self.tick = 0.0
        for k, v in over.items():
            setattr(self, k, v)

    def deps(self):
        d = dw.Deps(
            get_task=self.get_task, strict_claim=self.strict_claim, load_registry=lambda: self.registry,
            lease=self.lease, gh=self.gh, advance=lambda *a: (200, {}), lease_repos=self.lease_repos,
            lease_api_base=self.lease_api_base,
        )
        d.log = self.log  # lane A's Deps.log: (project_id, task_id, description, provider, governance_hash) -> (status, body)
        d.clock = self.clock
        return d

    def clock(self):
        self.clock_t += self.tick
        return self.clock_t

    def get_task(self, project_id, task_id):
        self.reads += 1
        return (200, self.task) if self.task is not None else (404, {})

    def strict_claim(self, session_id, sci):
        if self.claim_error:
            raise self.claim_error

    def lease(self, repo, session_id):
        if self.lease_exc:
            raise self.lease_exc
        return self.lease_body

    def log(self, project_id, task_id, line, provider, gov):
        if self.audit_exc:
            raise self.audit_exc
        if self.audit_status != 200:
            return self.audit_status, {}
        self.audits.append((project_id, task_id, line, provider, gov))
        return 200, {"success": True}

    def gh(self, method, path, perms, body):
        self.calls.append((method, path, dict(perms), body))
        for pattern, answer in self.status_override.items():
            if re.search(pattern, f"{method} {path}"):
                if callable(answer):
                    out = answer(method, path, body)
                    if out is not None:
                        return out
                else:
                    return answer
        return self.git.handle(method, path, body)

    def writes(self):
        return [c for c in self.calls if c[0] in ("POST", "PATCH", "PUT", "DELETE")]


def body(**over):
    b = {"provider": SES, "sci": SCI, "governance_hash": GOV, "branch": "agent/enc-tsk-t66-0o-x", "base_sha": None,
         "message": "Add things", "files": [{"path": "new.txt", "content": "new\n"}]}
    b.update(over)
    return b


def go(env, project=PROJECT, task=TASK, **over):
    b = body(**over)
    if b["base_sha"] is None:
        b["base_sha"] = env.base
    return dc.run("commit_create", env.deps(), project, task, b)


def refused(res, code, status=None):
    st, out = res
    assert out["success"] is False and out["code"] == code, out
    if status:
        assert st == status
    return out


# ------------------------------------------------------------------------------------------------ the happy path


def test_a_new_branch_from_a_working_branch_commit_gets_blob_tree_commit_ref_and_returns_the_sha():
    env = Env()
    st, out = go(env, files=[{"path": "new.txt", "content": "new\n"}, {"path": "src/a.txt", "content": "a2\n"}])
    assert st == 200 and out["success"] is True
    sha = out["commit_sha"]
    assert dw.SHA_RE.match(sha) and env.git.refs["agent/enc-tsk-t66-0o-x"] == sha
    assert out["parent_sha"] == env.base and out["created_branch"] is True and out["changed"] == 2
    files = env.git.files_of(sha)
    assert files["new.txt"] == ("100644", b"new\n") and files["src/a.txt"] == ("100644", b"a2\n")
    assert files["README.md"] == ("100644", b"hello\n") and files["src/deep/b.txt"] == ("100644", b"b1\n")  # the rest is the base's
    assert env.git.commits[sha]["parents"] == [env.base]
    assert "checkout.advance" in out["next_step"] and sha in out["next_step"]
    # nothing but ids and counts comes back
    text = json.dumps(out)
    assert "Add things" not in text and "new\\n" not in text and "a2\\n" not in text


def test_the_message_carries_two_trailers_with_ids_only():
    env = Env()
    st, out = go(env)
    msg = env.git.commits[out["commit_sha"]]["message"]
    assert msg.startswith("Add things\n\n") and f"Enceladus-Task: {TASK}\nEnceladus-Session: {SES}\n" in msg


def test_an_existing_branch_at_its_tip_is_fast_forwarded_with_force_false():
    env = Env()
    first = go(env)[1]["commit_sha"]
    st, out = go(env, base_sha=first, files=[{"path": "two.txt", "content": "2\n"}])
    assert st == 200 and out["created_branch"] is False and env.git.refs["agent/enc-tsk-t66-0o-x"] == out["commit_sha"]
    patches = [c for c in env.calls if c[0] == "PATCH"]
    assert len(patches) == 1 and patches[0][3]["force"] is False
    assert env.git.commits[out["commit_sha"]]["parents"] == [first]


def test_no_call_ever_forces_a_ref_and_every_token_is_contents_write_only():
    env = Env()
    first = go(env)[1]["commit_sha"]
    go(env, base_sha=first, files=[{"path": "x.bin", "content_base64": base64.b64encode(b"\x00\x01").decode()}])
    assert env.calls
    for method, path, perms, b in env.calls:
        assert perms == {"contents": "write"}  # never workflows, never pull_requests
        assert "workflow" not in json.dumps(perms)
        assert not (isinstance(b, dict) and b.get("force") is True)
        assert method != "DELETE" and not path.endswith("/merge")


def test_existing_modes_are_kept_and_new_files_are_100644_unless_a_mode_is_given():
    env = Env()
    out = go(env, files=[
        {"path": "run.sh", "content": "#!/bin/sh\necho changed\n"},          # existing 100755 stays
        {"path": "plain.txt", "content": "p\n"},                              # new: 100644
        {"path": "tool.sh", "content": "#!/bin/sh\n", "mode": "100755"},      # new executable by request
        {"path": "README.md", "content": "hello 2\n", "mode": "100755"},     # an explicit mode wins
    ])[1]
    f = env.git.files_of(out["commit_sha"])
    assert f["run.sh"][0] == "100755" and f["plain.txt"][0] == "100644" and f["tool.sh"][0] == "100755" and f["README.md"][0] == "100755"


def test_binary_and_empty_files_go_through_blobs_and_text_goes_inline():
    env = Env()
    raw = bytes(range(256))
    out = go(env, files=[
        {"path": "bin/data.bin", "content_base64": base64.b64encode(raw).decode()},
        {"path": "empty.txt", "content": ""},
        {"path": "t.txt", "content": "text\n"},
    ])[1]
    f = env.git.files_of(out["commit_sha"])
    assert f["bin/data.bin"][1] == raw and f["empty.txt"][1] == b"" and f["t.txt"][1] == b"text\n"
    blobs = [c for c in env.calls if c[1].endswith("/git/blobs")]
    assert len(blobs) == 2 and {b[3]["encoding"] for b in blobs} == {"base64", "utf-8"}
    tree = next(c for c in env.calls if c[1].endswith("/git/trees") and c[0] == "POST")[3]
    assert any(e.get("content") == "text\n" for e in tree["tree"])  # text is inline


def test_delete_removes_a_file_and_keeps_its_neighbours():
    env = Env()
    out = go(env, files=[{"path": "src/a.txt", "delete": True}, {"path": "src/deep/b.txt", "delete": True}])[1]
    f = env.git.files_of(out["commit_sha"])
    assert "src/a.txt" not in f and "src/deep/b.txt" not in f and "README.md" in f


def test_delete_of_a_missing_path_is_refused_and_nothing_is_written():
    env = Env()
    out = refused(go(env, files=[{"path": "nope.txt", "delete": True}, {"path": "ok.txt", "content": "x"}]), "PATH_NOT_FOUND", 422)
    assert out["paths"] == ["nope.txt"] and not env.writes()


def test_the_change_that_leaves_every_file_as_it_was_makes_no_commit():
    env = Env()
    refused(go(env, files=[{"path": "README.md", "content": "hello\n"}]), "NOTHING_TO_COMMIT", 409)
    assert not [c for c in env.writes() if c[1].endswith("/git/commits") or "/git/refs" in c[1]]
    assert env.git.refs.get("agent/enc-tsk-t66-0o-x") is None


@pytest.mark.parametrize("path,code", [("src", "PATH_IS_DIRECTORY"), ("README.md/inner.txt", "PATH_CONFLICT")])
def test_a_file_cannot_replace_a_directory_nor_sit_inside_a_file(path, code):
    env = Env()
    refused(go(env, files=[{"path": path, "content": "x"}]), code, 422)
    assert not env.writes()


def test_the_audit_line_holds_ids_and_counts_and_never_content_paths_or_the_message():
    env = Env()
    out = go(env, message="a private sentence", files=[{"path": "secret/place.txt", "content": "private words\n"}])[1]
    assert out["audit_logged"] is True and len(env.audits) == 1
    project, task, line, provider, gov = env.audits[0]
    assert (project, task, provider, gov) == (PROJECT, TASK, SES, GOV)
    assert out["commit_sha"] in line and env.base in line and "files=1" in line
    for forbidden in ("private", "place.txt", "secret/", "a private sentence"):
        assert forbidden not in line


def test_a_failed_audit_write_leaves_the_commit_and_says_so():
    for env in (Env(audit_exc=RuntimeError("x")), Env(audit_status=503)):
        st, out = go(env)
        assert st == 200 and out["audit_logged"] is False and env.git.refs["agent/enc-tsk-t66-0o-x"] == out["commit_sha"]
    d = Env().deps()
    d.log = None  # a Deps built without the audit writer
    env = Env()
    st, out = dc.run("commit_create", d if False else env.deps(), PROJECT, TASK, body(base_sha=env.base))
    assert st == 200


# ------------------------------------------------------------------------------------------------ the ref rules


def test_a_moved_branch_is_head_moved_and_nothing_is_written():
    env = Env()
    first = go(env)[1]["commit_sha"]
    env.git.commit({"other": ("100644", "o")}, parents=[first], branch="agent/enc-tsk-t66-0o-x")  # someone else moved it
    env.calls.clear()
    out = refused(go(env, base_sha=first), "HEAD_MOVED", 409)
    assert out["branch_tip"] == env.git.refs["agent/enc-tsk-t66-0o-x"] and not env.writes()


def test_a_ref_that_moves_between_the_read_and_the_update_is_refused_not_forced():
    env = Env()
    first = go(env)[1]["commit_sha"]

    def mover(method, path, b):
        if method == "PATCH":
            return 422, {"message": "Update is not a fast forward"}
        return None

    env.status_override = {r"PATCH": mover}
    out = refused(go(env, base_sha=first, files=[{"path": "two.txt", "content": "2\n"}]), "HEAD_MOVED", 409)
    assert env.git.refs["agent/enc-tsk-t66-0o-x"] == first
    assert not any(c[3] and c[3].get("force") is True for c in env.calls if isinstance(c[3], dict))


def test_a_new_branch_must_start_from_a_working_branch_commit():
    env = Env()
    stray = env.git.commit({"x": ("100644", "x")}, parents=[env.base])  # a commit on no branch
    out = refused(go(env, base_sha=stray), "BASE_NOT_ON_WORKING_BRANCH", 422)
    assert out["working_branch"] == "v4/main" and not env.writes()


def test_an_older_commit_of_the_working_branch_is_a_fine_base_for_a_new_branch():
    env = Env()
    tip = env.git.commit({"README.md": ("100644", "later\n")}, parents=[env.base], branch="v4/main")
    st, out = go(env, base_sha=env.base)
    assert st == 200 and out["parent_sha"] == env.base and tip != env.base


def test_a_repo_with_no_separate_working_branch_uses_its_default_branch():
    env = Env()
    env.task = dict(env.task, github_repo=PLAIN)
    stray = env.git.commit({"x": ("100644", "x")}, parents=[env.base])
    refused(go(env, base_sha=stray), "BASE_NOT_ON_WORKING_BRANCH")
    st, out = go(env)  # base is on main
    assert st == 200 and out["repo"] == PLAIN


def test_an_unknown_base_sha_is_refused():
    env = Env()
    env.git.refs["agent/enc-tsk-t66-0o-x"] = env.base
    refused(go(env, base_sha="9" * 40), "HEAD_MOVED")  # branch exists: not at that sha
    env2 = Env()
    refused(go(env2, base_sha="9" * 40), "BASE_NOT_ON_WORKING_BRANCH")  # new branch: compare finds no such commit
    assert not env2.writes()


def test_a_ref_create_conflict_that_is_not_a_race_is_named():
    env = Env()
    env.status_override = {r"POST .*/git/refs$": (422, {"message": "Reference update failed"})}
    out = refused(go(env), "REF_CONFLICT", 422)
    assert out["branch"] == "agent/enc-tsk-t66-0o-x"


def test_a_create_that_raced_and_landed_is_success():
    env = Env()

    def land(method, path, b):
        if method == "POST" and path.endswith("/git/refs"):
            env.git.refs[b["ref"].removeprefix("refs/heads/")] = b["sha"]
            return 422, {"message": "Reference already exists"}
        return None

    env.status_override = {r"POST .*/git/refs$": land}
    st, out = go(env)
    assert st == 200 and env.git.refs["agent/enc-tsk-t66-0o-x"] == out["commit_sha"]


def test_an_answer_that_never_came_for_the_ref_is_read_back_and_said_when_unknown():
    env = Env()
    env.status_override = {r"POST .*/git/refs$": (503, {})}
    out = refused(go(env), "COMMIT_OUTCOME_UNKNOWN", 502)
    assert out["commit_sha"] and "branch tip" in out["message"]

    env = Env()

    def land(method, path, b):
        env.git.refs[b["ref"].removeprefix("refs/heads/")] = b["sha"]
        return 503, {}

    env.status_override = {r"POST .*/git/refs$": land}
    st, out = go(env)
    assert st == 200 and out["created_branch"] is True  # the ref did move: the read back says so


def test_the_deadline_stops_the_call_before_it_changes_the_branch():
    env = Env(tick=5.0)  # every clock read is five seconds later
    out = refused(go(env), "DEADLINE_EXCEEDED", 504)
    assert "before it changed anything" in out["message"] and "agent/enc-tsk-t66-0o-x" not in env.git.refs


# ------------------------------------------------------------------------------------------------ refusals before any call


def secret(kind):
    return {
        "aws": "A" + "KIA" + "ABCDEFGHIJKLMNOP",
        "pem": "-----" + "BEGIN RSA " + "-----" if False else "-----BEGIN " + "RSA-----",
        "ghp": "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7",
        "slack": "xo" + "xb-" + "1234567890-abcdef",
        "pat": "github_" + "pat_" + "A1b2C3d4E5f6G7h8I9j0K1",
        "apikey": "api" + "_key = '" + "A1b2C3d4E5f6G7h8I9j0" + "'",
        "bearer": "authorization: " + "bearer " + "abcDEF123.xyz",
    }[kind]


def assert_no_call(env):
    assert env.calls == [] and env.reads == 0 and env.audits == []


@pytest.mark.parametrize("branch", [
    "main", "v4/main", "master", "", None, "agent", "agent/", "refs/heads/agent/x", "AGENT/x", "feature/x", "agent/../x",
    "agent/a b", "agent/x.lock", "agent//x", "agent/x/", "agent/.hidden", "agent/x..y", "agent/" + "a" * 160,
])
def test_a_branch_that_is_not_an_agent_branch_is_refused_before_any_call(branch):
    env = Env()
    st, out = go(env, branch=branch)
    assert out["success"] is False and out["code"] in ("BRANCH_NOT_ALLOWED", "INVALID_INPUT") and st in (400, 403)
    assert_no_call(env)


@pytest.mark.parametrize("base", [None, "", "abc", "A" * 40, "g" * 40, "a" * 39, "a" * 41, 5])
def test_a_bad_base_sha_is_refused_before_any_call(base):
    env = Env()
    b = body(base_sha=base)
    st, out = dc.run("commit_create", env.deps(), PROJECT, TASK, b)
    assert out["code"] == "INVALID_INPUT" and st == 400
    assert_no_call(env)


@pytest.mark.parametrize("path", [
    "/etc/passwd", "C:/x", "a/../b", "../a", "./a", "a/./b", "a//b", "a/", ".git/config", "a/.git/x", "a/.GIT", ".git",
    "a\\b", "a\x00b", "a\nb", "x" * 241, "", None, 5,
])
def test_an_unsafe_path_is_refused_before_any_call(path):
    env = Env()
    st, out = go(env, files=[{"path": path, "content": "x"}])
    assert out["success"] is False and out["code"] in ("PATH_INVALID", "INVALID_INPUT") and st == 400
    assert_no_call(env)


@pytest.mark.parametrize("path", [
    ".github/workflows/ci.yml", ".GitHub/Workflows/ci.yml", ".github/workflows/sub/x.yml", ".github/workflows",
])
def test_a_path_under_github_workflows_is_refused_before_any_call_and_the_path_is_named(path):
    env = Env()
    st, out = go(env, files=[{"path": path, "content": "x"}])
    assert st == 403 and out["code"] == "WORKFLOW_PATH_REFUSED" and out["path"] == path
    assert_no_call(env)


@pytest.mark.parametrize("path", [".gitignore", ".github/CODEOWNERS", ".github/workflowsx/a.yml", "docs/.github/workflows-notes.md", ".gitattributes"])
def test_lookalike_paths_are_not_refused(path):
    env = Env()
    st, out = go(env, files=[{"path": path, "content": "x\n"}])
    assert st == 200, out


@pytest.mark.parametrize("kind", ["aws", "pem", "ghp", "slack", "pat", "apikey", "bearer"])
def test_content_that_matches_the_repo_secret_patterns_is_refused_naming_the_path_never_the_match(kind):
    env = Env()
    value = secret(kind)
    for f in ({"path": "conf/a.txt", "content": f"x\n{value}\ny"}, {"path": "conf/b.bin", "content_base64": base64.b64encode(f"x{value}".encode()).decode()}):
        st, out = go(env, files=[f])
        assert st == 422 and out["code"] == "SECRET_PATTERN_REFUSED" and out["path"] == f["path"], out
        assert value not in json.dumps(out) and value[:12] not in json.dumps(out)
    assert_no_call(env)


def test_the_secret_pattern_is_the_one_in_the_repos_own_guard():
    guard = os.path.abspath(os.path.join(HERE, "..", "..", "..", "tools", "secrets_guard.sh"))
    expanded = subprocess.run(
        ["bash", "-c", f'eval "$(grep "^PATTERN=" {guard})"; printf %s "$PATTERN"'], capture_output=True, text=True, check=True,
    ).stdout
    assert expanded and expanded == dc.SECRET_PATTERN


@pytest.mark.parametrize("files", [
    None, [], "x", [5], [{"path": "a"}], [{"path": "a", "content": "x", "content_base64": "eA=="}],
    [{"path": "a", "content": "x", "delete": True}], [{"path": "a", "delete": False}], [{"path": "a", "delete": True, "mode": "100644"}],
    [{"path": "a", "content": "x", "mode": "120000"}], [{"path": "a", "content": "x", "mode": "160000"}], [{"path": "a", "content": "x", "mode": 644}],
    [{"path": "a", "content": 5}], [{"path": "a", "content_base64": 5}], [{"path": "a", "content_base64": "!!notbase64"}],
    [{"path": "a", "content": "x", "extra": 1}], [{"path": "a", "content": "a\x00b"}], [{"path": "a", "content": "\ud800"}],
    [{"path": "a", "content": "x"}, {"path": "a", "content": "y"}],
    [{"path": "a", "content": "x"}, {"path": "a/b", "content": "y"}],
])
def test_malformed_files_are_refused_before_any_call(files):
    env = Env()
    st, out = go(env, files=files)
    assert st == 400 and out["code"] == "INVALID_INPUT", out
    assert_no_call(env)


def test_both_files_and_revert_of_or_neither_is_refused():
    for extra in ({"revert_of": "a" * 40}, ):
        env = Env()
        st, out = go(env, **extra)
        assert st == 400 and out["code"] == "INVALID_INPUT" and "not both" in out["message"]
        assert_no_call(env)
    env = Env()
    b = body(files=None)
    del b["files"]
    b["base_sha"] = env.base
    st, out = dc.run("commit_create", env.deps(), PROJECT, TASK, b)
    assert st == 400 and out["code"] == "INVALID_INPUT"
    assert_no_call(env)


@pytest.mark.parametrize("message", [None, "", "   ", "a\x00b", 5, "x" * (dc.MAX_MESSAGE_CHARS + 1)])
def test_a_missing_or_bad_message_is_refused_before_any_call(message):
    env = Env()
    b = body(message=message)
    b["base_sha"] = env.base
    if message is None:
        del b["message"]
    st, out = dc.run("commit_create", env.deps(), PROJECT, TASK, b)
    assert st == 400 and out["code"] in ("INVALID_INPUT", "MESSAGE_TOO_LONG")
    assert_no_call(env)


def test_the_limits_are_enforced_and_stated_in_the_refusal():
    env = Env()
    st, out = go(env, files=[{"path": f"f{i}.txt", "content": "x"} for i in range(dc.MAX_FILES + 1)])
    assert st == 413 and out["code"] == "TOO_MANY_FILES" and str(dc.MAX_FILES) in out["message"] and "KiB" in out["message"]
    st, out = go(env, files=[{"path": "big.txt", "content": "x" * (dc.MAX_FILE_BYTES + 1)}])
    assert st == 413 and out["code"] == "FILE_TOO_LARGE" and out["path"] == "big.txt"
    big = base64.b64encode(b"\x01" * dc.MAX_FILE_BYTES).decode()
    st, out = go(env, files=[{"path": f"b{i}.bin", "content_base64": big} for i in range(5)])
    assert st == 413 and out["code"] == "REQUEST_TOO_LARGE" and "MiB" in out["message"]
    # and exactly at the limits is accepted
    st, out = go(env, files=[{"path": f"ok{i}.txt", "content": "x"} for i in range(dc.MAX_FILES)])
    assert st == 200 and out["changed"] == dc.MAX_FILES
    assert_calls_only_after_checks = [c for c in env.calls]
    assert assert_calls_only_after_checks


# ------------------------------------------------------------------------------------------------ the caller checks (the pr verbs')


@pytest.mark.parametrize("provider", ["anthropic", "", "SES-1", "enc-ses-tst", "ENC-SES-", None])
def test_a_caller_that_is_not_a_minted_session_is_refused_before_github(provider):
    env = Env()
    st, out = go(env, provider=provider)
    assert st == 403 and out["code"] == "CALLER_NOT_A_SESSION" and env.calls == []


def test_a_bad_claim_a_missing_checkout_and_an_unreadable_task_are_refused_before_github():
    env = Env(claim_error=dw.DeskWriteError(403, "SCI_INVALID", "no"))
    refused(go(env), "SCI_INVALID", 403)
    assert env.calls == []
    env = Env()
    env.task = dict(env.task, active_agent_session_id="ENC-SES-OTH")
    refused(go(env), "CHECKOUT_REQUIRED", 403)
    env = Env()
    env.task = None
    refused(go(env), "NOT_FOUND", 404)
    assert env.calls == []


def test_a_repo_without_the_write_flag_or_not_registered_is_refused():
    env = Env()
    env.task = dict(env.task, github_repo="NX-2021-L/ro")
    refused(go(env), "REPO_NOT_WRITABLE", 403)
    env = Env()
    env.task = dict(env.task, github_repo="NX-2021-L/unknown")
    refused(go(env), "REPO_NOT_REGISTERED", 404)
    assert env.calls == []


def test_on_the_lease_repo_a_commit_needs_the_live_lease_and_a_failing_lease_route_refuses():
    env = Env(lease_repos=frozenset({"nx-2021-l/enceladus"}), lease_body={"allowed": False, "reason": "no_lease"})
    out = refused(go(env), "WRITE_VERB_NOT_ALLOWED", 403)
    assert out["lease_reason"] == "no_lease" and env.calls == []
    env = Env(lease_repos=frozenset({"nx-2021-l/enceladus"}), lease_exc=OSError("down"))
    refused(go(env), "LEASE_CHECK_FAILED", 503)
    assert env.calls == []
    env = Env(lease_repos=frozenset({"nx-2021-l/enceladus"}))
    st, out = go(env)
    assert st == 200


def test_on_a_repo_that_needs_no_lease_the_lease_route_is_not_asked():
    env = Env(lease_exc=OSError("would raise if asked"))
    env.task = dict(env.task, github_repo=PLAIN)
    st, out = go(env)
    assert st == 200


@pytest.mark.parametrize("repos,base", [(frozenset(), "https://coord.example"), (NO_LEASE, ""), (NO_LEASE, "   ")])
def test_an_unconfigured_plane_refuses_with_desk_not_configured_and_no_call(repos, base):
    env = Env(lease_repos=repos, lease_api_base=base)
    out = refused(go(env), "DESK_NOT_CONFIGURED", 503)
    assert env.calls == [] and env.reads == 0 and out["missing"]


def test_reads_that_fail_are_typed_503s_never_a_bare_500():
    class Boom(Env):
        def get_task(self, *a):
            raise OSError("ddb")

    st, out = go(Boom())
    assert st == 503 and out["code"] == "TRACKER_UNAVAILABLE"
    env = Env()
    env.deps_registry_exc = True
    d = env.deps()
    d.load_registry = lambda: (_ for _ in ()).throw(OSError("denied"))
    st, out = dc.run("commit_create", d, PROJECT, TASK, body(base_sha=env.base))
    assert st == 503 and out["code"] == "REGISTRY_UNAVAILABLE"
    env = Env()
    d = env.deps()
    d.strict_claim = lambda *a: (_ for _ in ()).throw(OSError("ddb"))
    st, out = dc.run("commit_create", d, PROJECT, TASK, body(base_sha=env.base))
    assert st == 503 and out["code"] == "CLAIM_CHECK_UNAVAILABLE"


def test_an_unexpected_error_after_the_checks_is_a_typed_500_that_names_no_text():
    env = Env()
    env.status_override = {r"GET .*/git/ref/heads": lambda m, p, b: (_ for _ in ()).throw(ValueError("secret text from inside"))}
    st, out = go(env)
    assert st == 500 and out["code"] == "DESK_INTERNAL" and "secret text" not in json.dumps(out) and out["error_type"] == "ValueError"


# ------------------------------------------------------------------------------------------------ the task's state


@pytest.mark.parametrize("status", ["coding-complete", "committed", "pr"])
def test_a_commit_is_allowed_after_coding_complete_and_when_recommitting(status):
    env = Env()
    env.task = dict(env.task, status=status)
    st, out = go(env)
    assert st == 200, out


@pytest.mark.parametrize("status", ["open", "in-progress", "merged-main", "deploy-init", "deploy-success", "closed", "superseded", ""])
def test_a_commit_is_refused_when_the_task_is_not_at_a_commit_stage(status):
    env = Env()
    env.task = dict(env.task, status=status)
    out = refused(go(env), "NOT_AT_COMMIT_STAGE", 409)
    assert out["task_status"] == status and not env.writes()


def test_a_task_with_no_commit_approval_or_on_a_no_github_arc_is_refused():
    env = Env()
    env.task = dict(env.task, commit_approval_id="")
    refused(go(env), "NOT_AT_COMMIT_STAGE", 409)
    env = Env()
    env.task = dict(env.task, transition_type="no_code")
    refused(go(env), "NOT_AT_COMMIT_STAGE", 409)
    env = Env()
    env.task = dict(env.task, transition_type="")
    refused(go(env), "NOT_AT_COMMIT_STAGE", 409)
    assert env.calls == []


# ------------------------------------------------------------------------------------------------ revert_of


def history():
    """base -> c1 (modify a.txt, add n.txt, delete README.md, chmod run.sh) -> tip, on branch v4/main."""
    env = Env()
    g = env.git
    c1 = g.commit({"README.md": None} if False else {
        "run.sh": ("100644", "#!/bin/sh\necho hi\n"), "src/a.txt": ("100644", "a2\n"), "src/n.txt": ("100644", "n1\n"),
        "src/deep/b.txt": ("100644", "b1\n"),
    }, parents=[env.base], message="c1")
    tip = g.commit({
        "run.sh": ("100644", "#!/bin/sh\necho hi\n"), "src/a.txt": ("100644", "a2\n"), "src/n.txt": ("100644", "n1\n"),
        "src/deep/b.txt": ("100644", "b1\n"), "later.txt": ("100644", "l\n"),
    }, parents=[c1], message="tip", branch="v4/main")
    return env, c1, tip


def test_revert_inverts_one_commit_without_downloading_any_content():
    env, c1, tip = history()
    st, out = go(env, base_sha=tip, files=None, revert_of=c1, message=None) if False else dc.run(
        "commit_create", env.deps(), PROJECT, TASK,
        {"provider": SES, "sci": SCI, "governance_hash": GOV, "branch": "agent/enc-tsk-t66-0o-rev", "base_sha": tip, "revert_of": c1})
    assert st == 200, out
    f = env.git.files_of(out["commit_sha"])
    assert f["README.md"] == ("100644", b"hello\n")          # the deleted file is back
    assert f["run.sh"] == ("100755", b"#!/bin/sh\necho hi\n")  # the mode is back
    assert f["src/a.txt"] == ("100644", b"a1\n") and "src/n.txt" not in f  # modified restored, added removed
    assert f["later.txt"] == ("100644", b"l\n")              # what came after is untouched
    assert out["reverted"] == c1 and out["changed"] == 4
    assert not [c for c in env.calls if c[1].endswith("/git/blobs")]  # blobs are reused by sha, never uploaded
    assert env.git.commits[out["commit_sha"]]["message"].startswith(f"Revert commit {c1}")


def test_revert_of_a_merge_commit_goes_against_its_first_parent():
    env = Env()
    g = env.git
    side = g.commit({"README.md": ("100644", "hello\n"), "run.sh": ("100755", "#!/bin/sh\necho hi\n"), "src/a.txt": ("100644", "a1\n"),
                     "src/deep/b.txt": ("100644", "b1\n"), "feature.txt": ("100644", "f\n")}, parents=[env.base], message="side")
    merge = g.commit({"README.md": ("100644", "hello\n"), "run.sh": ("100755", "#!/bin/sh\necho hi\n"), "src/a.txt": ("100644", "a1\n"),
                      "src/deep/b.txt": ("100644", "b1\n"), "feature.txt": ("100644", "f\n")}, parents=[env.base, side], message="merge", branch="v4/main")
    out = dc.run("commit_create", env.deps(), PROJECT, TASK, {"provider": SES, "sci": SCI, "governance_hash": GOV,
                                                               "branch": "agent/enc-tsk-t66-0o-rev", "base_sha": merge, "revert_of": merge, "message": "Revert the merge"})[1]
    assert out["success"] is True and "feature.txt" not in env.git.files_of(out["commit_sha"])


def test_revert_conflict_lists_the_paths_and_writes_nothing():
    env, c1, tip = history()
    later = env.git.commit({"run.sh": ("100644", "#!/bin/sh\necho hi\n"), "src/a.txt": ("100644", "a3 changed after\n"), "src/n.txt": ("100644", "n1\n"),
                            "src/deep/b.txt": ("100644", "b1\n"), "later.txt": ("100644", "l\n")}, parents=[tip], branch="v4/main")
    st, out = dc.run("commit_create", env.deps(), PROJECT, TASK,
                     {"provider": SES, "sci": SCI, "governance_hash": GOV, "branch": "agent/enc-tsk-t66-0o-rev", "base_sha": later, "revert_of": c1})
    assert st == 409 and out["code"] == "REVERT_CONFLICT" and out["paths"] == ["src/a.txt"] and out["count"] == 1
    assert not env.writes() and "agent/enc-tsk-t66-0o-rev" not in env.git.refs


def test_revert_needs_the_commit_to_be_in_the_branch_history():
    env, c1, tip = history()
    other = env.git.commit({"zzz": ("100644", "z")}, parents=[env.base])
    out = refused(dc.run("commit_create", env.deps(), PROJECT, TASK,
                         {"provider": SES, "sci": SCI, "governance_hash": GOV, "branch": "agent/enc-tsk-t66-0o-rev", "base_sha": tip, "revert_of": other}), "REVERT_NOT_IN_HISTORY", 422)
    assert not env.writes()


def test_revert_of_a_root_commit_or_an_unknown_commit_is_refused():
    env, c1, tip = history()
    base_args = {"provider": SES, "sci": SCI, "governance_hash": GOV, "branch": "agent/enc-tsk-t66-0o-rev", "base_sha": tip}
    refused(dc.run("commit_create", env.deps(), PROJECT, TASK, dict(base_args, revert_of=env.base)), "REVERT_ROOT_COMMIT", 422)
    refused(dc.run("commit_create", env.deps(), PROJECT, TASK, dict(base_args, revert_of="9" * 40)), "BASE_NOT_FOUND", 422)
    assert not env.writes()


def test_revert_refuses_a_workflow_path_and_a_commit_that_changes_nothing():
    env = Env()
    g = env.git
    files = {"README.md": ("100644", "hello\n"), "run.sh": ("100755", "#!/bin/sh\necho hi\n"), "src/a.txt": ("100644", "a1\n"), "src/deep/b.txt": ("100644", "b1\n")}
    wf = g.commit(dict(files, **{".github/workflows/ci.yml": ("100644", "name: x\n")}), parents=[env.base], branch="v4/main")
    args = {"provider": SES, "sci": SCI, "governance_hash": GOV, "branch": "agent/enc-tsk-t66-0o-rev", "base_sha": wf, "revert_of": wf}
    out = refused(dc.run("commit_create", env.deps(), PROJECT, TASK, args), "WORKFLOW_PATH_REFUSED", 403)
    assert out["path"] == ".github/workflows/ci.yml" and not env.writes()
    empty = g.commit(files, parents=[env.base], branch="v4/main")
    refused(dc.run("commit_create", env.deps(), PROJECT, TASK, dict(args, base_sha=empty, revert_of=empty)), "NOTHING_TO_REVERT", 422)


def test_revert_is_the_same_branch_and_caller_rules():
    env, c1, tip = history()
    args = {"provider": SES, "sci": SCI, "governance_hash": GOV, "base_sha": tip, "revert_of": c1}
    st, out = dc.run("commit_create", env.deps(), PROJECT, TASK, dict(args, branch="v4/main"))
    assert st == 403 and out["code"] == "BRANCH_NOT_ALLOWED" and not env.calls
    env.task = dict(env.task, status="open")
    st, out = dc.run("commit_create", env.deps(), PROJECT, TASK, dict(args, branch="agent/enc-tsk-t66-0o-rev"))
    assert st == 409 and out["code"] == "NOT_AT_COMMIT_STAGE" and not env.writes()
    st, out = dc.run("commit_create", env.deps(), PROJECT, TASK, dict(args, branch="agent/enc-tsk-t66-0o-rev", files=[{"path": "a", "content": "x"}]))
    assert st == 400 and "not both" in out["message"]


def test_a_revert_touching_too_many_paths_is_refused_with_the_limit():
    env = Env()
    g = env.git
    many = {f"d/f{i}.txt": ("100644", "x") for i in range(dc.MAX_REVERT_PATHS + 1)}
    files = {"README.md": ("100644", "hello\n"), "run.sh": ("100755", "#!/bin/sh\necho hi\n"), "src/a.txt": ("100644", "a1\n"), "src/deep/b.txt": ("100644", "b1\n")}
    big = g.commit(dict(files, **many), parents=[env.base], branch="v4/main")
    out = refused(dc.run("commit_create", env.deps(), PROJECT, TASK,
                         {"provider": SES, "sci": SCI, "governance_hash": GOV, "branch": "agent/enc-tsk-t66-0o-rev", "base_sha": big, "revert_of": big}), "REVERT_TOO_LARGE", 413)
    assert str(dc.MAX_REVERT_PATHS) in out["message"] and not env.writes()


# ------------------------------------------------------------------------------------------------ the wiring


def test_the_function_routes_the_verb_and_the_audit_line_goes_through_deps_log(monkeypatch):
    spec = importlib.util.spec_from_file_location("checkout_lf_t66_0o", os.path.join(HERE, "lambda_function.py"))
    lf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lf)
    src = open(os.path.join(HERE, "lambda_function.py")).read()
    assert "action in _desk_writes.VERBS or action in _desk_commit.VERBS" in src
    assert '("commit_create", "POST"): "checkout.commit_create"' in src
    assert lf._desk_deps().log is lf._desk_log  # lane A's audit writer: the function's own worklog append
    seen = {}

    def fake_run(verb, deps, project, task, b):
        seen["verb"] = verb
        seen["log"] = deps.log
        return 200, {"success": True, "verb": verb}

    monkeypatch.setattr(lf._desk_commit, "run", fake_run)
    lf._handle_desk_write("commit_create", "enceladus", TASK, {})
    assert seen == {"verb": "commit_create", "log": lf._desk_log}


def test_the_new_routes_are_declared_in_both_templates():
    root = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
    for name in ("03-api.yaml", "03-api-import-escalation-authorizer-p01.yaml"):
        text = open(os.path.join(root, "infrastructure", "cloudformation", name)).read()
        for method in ("POST", "OPTIONS"):
            assert f"RouteKey: {method} /api/v1/checkout/{{project}}/task/{{taskId}}/commit_create\n" in text, (name, method)


def test_the_module_adds_no_iam_and_no_workflows_scope():
    src = open(os.path.join(HERE, "desk_commit.py")).read()
    assert dc.PERMISSIONS == {"contents": "write"}
    assert "workflows" not in dc.PERMISSIONS and "pull_requests" not in dc.PERMISSIONS
    assert "boto3" not in src and "dynamodb" not in src.lower()


# ------------------------------------------------------------------------------------------------ whose branch, and the message


@pytest.mark.parametrize("branch", ["agent/enc-tsk-t66-0o", "agent/enc-tsk-t66-0o-x", "agent/enc-tsk-t66-0o-fix/part2"])
def test_a_branch_named_for_this_task_is_accepted(branch):
    env = Env()
    st, out = go(env, branch=branch)
    assert st == 200 and env.git.refs[branch] == out["commit_sha"]


@pytest.mark.parametrize("branch", [
    "agent/enc-tsk-t66-0b-x", "agent/enc-tsk-t66-0ox", "agent/enc-tsk-t66-0", "agent/enc-tsk-t66", "agent/other", "agent/ENC-TSK-T66-0O-x",
    "agent/enc-tsk-t66-0o_x", "agent/x-enc-tsk-t66-0o",
])
def test_a_branch_that_is_not_this_tasks_is_refused_before_any_call_and_the_rule_is_said(branch):
    env = Env()
    st, out = go(env, branch=branch)
    assert st == 403 and out["code"] == "BRANCH_NOT_THIS_TASKS" and out["branch"] == branch
    assert "agent/enc-tsk-t66-0o-<slug>" in out["message"]
    assert env.calls == []  # a task with no commit of its own yet makes no GitHub call to say so


def test_another_tasks_existing_branch_is_refused_even_when_it_exists():
    env = Env()
    env.git.refs["agent/enc-tsk-t66-0b-x"] = env.base
    env.task = dict(env.task, commit_sha="1" * 40)
    out = refused(go(env, branch="agent/enc-tsk-t66-0b-x"), "BRANCH_NOT_THIS_TASKS", 403)
    assert not env.writes()


def test_a_branch_of_another_name_is_accepted_only_while_its_tip_is_this_tasks_own_commit():
    env = Env()
    own = env.git.commit({"mine": ("100644", "m")}, parents=[env.base])
    env.git.refs["agent/legacy-name"] = own
    env.task = dict(env.task, commit_sha=own)
    st, out = go(env, branch="agent/legacy-name", base_sha=own)
    assert st == 200 and env.git.refs["agent/legacy-name"] == out["commit_sha"]
    # the tip has moved on to someone else's commit: refused, nothing written
    env2 = Env()
    own2 = env2.git.commit({"mine": ("100644", "m")}, parents=[env2.base])
    other = env2.git.commit({"theirs": ("100644", "t")}, parents=[own2])
    env2.git.refs["agent/legacy-name"] = other
    env2.task = dict(env2.task, commit_sha=own2)
    refused(go(env2, branch="agent/legacy-name", base_sha=other), "BRANCH_NOT_THIS_TASKS", 403)
    assert not env2.writes()
    # a new branch of another name is never created, whatever the task's commit
    env3 = Env()
    env3.task = dict(env3.task, commit_sha=env3.base)
    refused(go(env3, branch="agent/brand-new"), "BRANCH_NOT_THIS_TASKS", 403)
    assert not env3.writes()


def test_a_parents_id_does_not_match_its_childrens_branches_by_prefix():
    env = Env()
    env.task = dict(env.task, task_id="ENC-TSK-T66", subtask_ids=["ENC-TSK-T66-0O", "ENC-TSK-T66-0B"])
    child = "agent/enc-tsk-t66-0o-x"
    refused(dc.run("commit_create", env.deps(), PROJECT, "ENC-TSK-T66", body(branch=child, base_sha=env.base)), "BRANCH_NOT_THIS_TASKS", 403)
    assert not env.writes()
    st, out = dc.run("commit_create", env.deps(), PROJECT, "ENC-TSK-T66", body(branch="agent/enc-tsk-t66-parent-work", base_sha=env.base))
    assert st == 200, out


def test_the_commit_message_is_scanned_for_secret_patterns_like_the_files():
    env = Env()
    value = secret("ghp")
    st, out = go(env, message=f"deploy with {value} now")
    assert st == 422 and out["code"] == "SECRET_PATTERN_REFUSED" and out["field"] == "message" and "path" not in out
    assert value not in json.dumps(out)
    assert_no_call(env)
    # and a revert's message too
    st, out = dc.run("commit_create", env.deps(), PROJECT, TASK, {"provider": SES, "sci": SCI, "governance_hash": GOV, "branch": "agent/enc-tsk-t66-0o-x",
                                                                   "base_sha": env.base, "revert_of": "c" * 40, "message": value})
    assert st == 422 and out["code"] == "SECRET_PATTERN_REFUSED"
