"""ENC-TSK-T64-0D: the code read function (BRD DOC-DAA271DB76AF section 5.3).

Every archive here is built in memory from synthetic bytes; the fill and S3 are fakes.
Nothing calls the network, GitHub or AWS, and no value in this file is a credential.
"""
import hashlib
import importlib
import io
import json
import os
import pathlib
import sys
import tarfile
import time
import urllib.error

import pytest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import reads  # noqa: E402
import snapshot  # noqa: E402

lf = importlib.import_module("lambda_function")

COMMIT = "a" * 40
REPO = "NX-2021-L/example"
ENV = {
    "AWS_LAMBDA_FUNCTION_NAME": "enceladus-code-read-gamma",
    "S3_ENV_PREFIX": "gamma/",
    "S3_BUCKET": "bucket-under-test",
}
KEY = f"gamma/code-snapshots/{REPO}/{COMMIT}.tar.gz"


# ---------------------------------------------------------------------------- archive builders


def build_tar(members, top="o-r-" + COMMIT):
    """members: (name, bytes) file, (name, None) dir, (name, ('link'|'hard', target)), (name, ('dev',))."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
        d = tarfile.TarInfo(top)
        d.type = tarfile.DIRTYPE
        d.mode = 0o755
        tar.addfile(d)
        for name, payload in members:
            info = tarfile.TarInfo(name if name.startswith("/") else f"{top}/{name}")
            if payload is None:
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tar.addfile(info)
            elif isinstance(payload, tuple) and payload[0] == "link":
                info.type = tarfile.SYMTYPE
                info.linkname = payload[1]
                tar.addfile(info)
            elif isinstance(payload, tuple) and payload[0] == "hard":
                info.type = tarfile.LNKTYPE
                info.linkname = payload[1]
                tar.addfile(info)
            elif isinstance(payload, tuple) and payload[0] == "dev":
                info.type = tarfile.CHRTYPE
                tar.addfile(info)
            else:
                info.size = len(payload)
                info.mode = 0o644
                tar.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


GOOD = [
    ("README.md", b"# example\nalpha beta\nneedle here\n"),
    ("src", None),
    ("src/app.py", b"def a():\n    return 1\n\n\ndef needle():\n    return 'needle'\n"),
    ("src/deep", None),
    ("src/deep/x.txt", b"one\ntwo\nthree\n"),
    ("data.bin", b"\x00\x01\x02binary\x00"),
    ("big.txt", "".join(f"line {i}\n" for i in range(1, 1001)).encode()),
]


class FakeBody:
    def __init__(self, data):
        self._b = io.BytesIO(data)

    def read(self, n=-1):
        return self._b.read(n)


class FakeS3:
    def __init__(self, objects):
        self.objects = objects
        self.gets = 0

    def get_object(self, Bucket, Key):
        self.gets += 1
        if Key not in self.objects:
            raise RuntimeError("AccessDenied")  # a missing key answers 403 when ListBucket is not granted
        data = self.objects[Key]
        return {"ContentLength": len(data), "Body": FakeBody(data)}


@pytest.fixture(autouse=True)
def fresh_cache(tmp_path, monkeypatch):
    monkeypatch.setattr(lf, "_cache", snapshot.WarmCache(str(tmp_path / "warm")))


def event(action, args=None, repo=REPO, ref="v4/main", commit=COMMIT, **extra):
    return dict({"action": action, "repo": repo, "ref": ref, "commit": commit, "args": args or {}}, **extra)


def call(action, args=None, data=None, env=None, remaining=25.0, **kw):
    s3 = FakeS3({KEY: data if data is not None else build_tar(GOOD)})
    out = lf.handle(event(action, args, **kw), env=env or ENV, s3=s3, remaining_seconds=remaining)
    return out["status"], out


# ---------------------------------------------------------------------------- the three reads


def test_every_answer_carries_repo_ref_and_commit():
    for action, body in (("tree", {}), ("get", {"path": "README.md"}), ("search", {"pattern": "needle"})):
        status, out = call(action, body)
        assert status == 200 and out["success"] is True, out
        assert (out["repo"], out["ref"], out["commit"]) == (REPO, "v4/main", COMMIT)


def test_tree_lists_names_types_and_sizes_and_caps_depth():
    status, out = call("tree")
    names = {e["path"]: e for e in out["entries"]}
    assert names["README.md"]["type"] == "file" and names["README.md"]["size"] > 0
    assert names["src"]["type"] == "dir" and "src/app.py" not in names  # depth 1
    status, out = call("tree", {"path": "src", "depth": 9})
    assert out["depth"] == reads.TREE_DEPTH_CAP and out["depth_capped"] is True
    assert {e["path"] for e in out["entries"]} == {"src/app.py", "src/deep", "src/deep/x.txt"}


def test_get_returns_text_total_lines_and_blob_id():
    status, out = call("get", {"path": "src/deep/x.txt", "line_start": 2, "line_end": 3})
    assert out["text"] == "two\nthree\n" and out["total_lines"] == 3 and out["line_start"] == 2 and out["line_end"] == 3
    body = b"one\ntwo\nthree\n"
    assert out["blob_id"] == hashlib.sha1(b"blob %d\x00" % len(body) + body).hexdigest()


def test_get_honours_the_400_line_limit():
    status, out = call("get", {"path": "big.txt"})
    assert status == 200 and out["line_end"] == 400 and out["truncated"] is True and out["next_line_start"] == 401
    status, out = call("get", {"path": "big.txt", "line_start": 1, "line_end": 401})
    assert status == 413 and out["error"]["code"] == "RANGE_TOO_LARGE"


def test_get_honours_the_64_kb_limit():
    wide = b"".join(b"x" * 999 + b"\n" for _ in range(200))  # 200 lines of 1000 bytes
    data = build_tar([("wide.txt", wide)])
    status, out = call("get", {"path": "wide.txt"}, data=data)
    assert status == 200 and len(out["text"].encode()) <= reads.MAX_BYTES and out["truncated"] is True
    assert out["line_end"] < 200 and out["next_line_start"] == out["line_end"] + 1
    status, out = call("get", {"path": "wide.txt", "line_start": 1, "line_end": 200}, data=data)
    assert status == 413 and out["error"]["code"] == "RANGE_TOO_LARGE"


def test_search_literal_is_default_and_regex_is_asked_for():
    status, out = call("search", {"pattern": "n.edle"})
    assert out["count"] == 0
    status, out = call("search", {"pattern": "n.edle", "regex": True})
    assert out["count"] == 3 and out["count_exact"] is True and out["truncated"] is False
    assert set(out["matches"][0]) == {"path", "line", "text", "before", "after"}


def test_search_context_glob_and_max_results():
    status, out = call("search", {"pattern": "line 1", "path_glob": "big.txt", "max_results": 3, "context_lines": 1})
    assert [m["path"] for m in out["matches"]] == ["big.txt"] * 3 and out["truncated"] is True
    assert out["count"] > 3 and out["matches"][0]["after"] == ["line 2"]
    status, out = call("search", {"pattern": "needle", "path_glob": "src/**/*.py"})
    assert [m["path"] for m in out["matches"]] == ["src/app.py", "src/app.py"]
    status, out = call("search", {"pattern": "needle", "path_glob": "*.md"})
    assert [m["path"] for m in out["matches"]] == ["README.md"]


def test_search_skips_binary_and_caps_limits():
    status, out = call("search", {"pattern": "binary"})
    assert out["count"] == 0  # data.bin is binary and never searched
    for bad in ({"max_results": 201}, {"context_lines": 6}, {"max_results": 0}):
        status, out = call("search", dict({"pattern": "x"}, **bad))
        assert status == 400 and out["error"]["code"] == "INVALID_INPUT"


def test_search_count_is_exact_up_to_a_stated_bound():
    data = build_tar([("many.txt", b"hit\n" * 1500)])
    status, out = call("search", {"pattern": "hit", "max_results": 5}, data=data)
    assert out["count"] == reads.SEARCH_COUNT_BOUND and out["count_exact"] is False
    assert out["count_bound"] == reads.SEARCH_COUNT_BOUND and len(out["matches"]) == 5 and out["truncated"] is True


# ---------------------------------------------------------------------------- every error of section 5.3


def test_snapshot_not_found_when_the_object_is_missing():
    out = lf.handle(event("get", {"path": "x"}), env=ENV, s3=FakeS3({}))
    assert (out["status"], out["error"]["code"]) == (404, "SNAPSHOT_NOT_FOUND") and out["success"] is False


def test_path_not_found_binary_range_and_pattern_codes():
    status, out = call("get", {"path": "nope.txt"})
    assert (status, out["error"]["code"]) == (404, "PATH_NOT_FOUND")
    status, out = call("tree", {"path": "nope"})
    assert (status, out["error"]["code"]) == (404, "PATH_NOT_FOUND")
    status, out = call("get", {"path": "data.bin"})
    assert (status, out["error"]["code"], out["error"]["type"], out["error"]["size"]) == (415, "BINARY_FILE", "binary", len(b"\x00\x01\x02binary\x00"))
    assert "text" not in out
    status, out = call("get", {"path": "big.txt", "line_start": 1, "line_end": 500})
    assert (status, out["error"]["code"]) == (413, "RANGE_TOO_LARGE")
    status, out = call("search", {"pattern": "(unclosed", "regex": True})
    assert (status, out["error"]["code"]) == (422, "PATTERN_INVALID")
    status, out = call("search", {"pattern": "x" * 501})
    assert (status, out["error"]["code"]) == (422, "PATTERN_INVALID")


def test_search_timeout_returns_partial_matches_with_truncated_true():
    first = b"aaaa\n" * 3  # sorts first and matches at once
    trap = b"a" * 40 + b"!\n"  # ^(a+)+$ backtracks for ever on this line
    data = build_tar([("a_first.txt", first), ("z_trap.txt", trap)])
    env = dict(ENV, SEARCH_TIME_BOUND_SECONDS="1")
    started = time.monotonic()
    status, out = call("search", {"pattern": "^(a+)+$", "regex": True}, data=data, env=env)
    assert time.monotonic() - started < 8
    assert status == 504 and out["error"]["code"] == "SEARCH_TIMEOUT" and out["truncated"] is True
    assert [m["path"] for m in out["matches"]] == ["a_first.txt"] * 3 and out["count_exact"] is False
    assert (out["repo"], out["commit"]) == (REPO, COMMIT)


def test_malformed_events_are_refused_before_anything_is_fetched():
    s3 = FakeS3({KEY: build_tar(GOOD)})
    bad = [
        event("get", {"path": "x"}, repo="../x/y"),
        event("get", {"path": "x"}, repo="a/b/c"),
        event("get", {"path": "x"}, repo="nobar"),
        event("get", {"path": "x"}, commit="A" * 40),
        event("get", {"path": "x"}, commit="a" * 39),
        event("get", {"path": "x"}, commit="main"),
        event("get", {"path": "x"}, ref="bad ref"),
        event("get", {"path": "x"}, key="gamma/code-snapshots/anything.tar.gz"),  # a key is never accepted
        event("get", {"path": "x", "token": "t"}),
        event("get", {"path": "/etc/passwd"}),
        event("get", {"path": "a/../../b"}),
        event("blame", {}),
        {"action": "get"},
        "not an object",
    ]
    for ev in bad:
        out = lf.handle(ev, env=ENV, s3=s3)
        assert out["status"] == 400 and out["error"]["code"] == "INVALID_INPUT", (ev, out)
    assert s3.gets == 0


def test_the_key_is_built_from_repo_and_commit_never_from_input():
    assert lf.snapshot_key("gamma/", REPO, COMMIT) == KEY
    seen = []

    class Spy(FakeS3):
        def get_object(self, Bucket, Key):
            seen.append((Bucket, Key))
            return super().get_object(Bucket, Key)

    out = lf.handle(event("tree"), env=ENV, s3=Spy({KEY: build_tar(GOOD)}))
    assert out["status"] == 200 and seen == [("bucket-under-test", KEY)]


def test_an_http_shaped_event_is_refused():
    out = lf.handle(dict(event("tree"), requestContext={"http": {"method": "POST"}}), env=ENV, s3=FakeS3({KEY: build_tar(GOOD)}))
    assert out["status"] == 403 and out["error"]["code"] == "PERMISSION_DENIED"


# ---------------------------------------------------------------------------- unpacking refuses unsafe archives


@pytest.mark.parametrize("members,reason", [
    ([("/etc/evil", b"x")], "absolute_path"),
    ([("sub/../../escape.txt", b"x")], "parent_reference"),
    ([("link", ("link", "/etc/passwd")), ("link/x", b"x")], "collision"),  # a member under a skipped link
    ([("lk", ("link", "x")), ("lk", b"x")], "collision"),
    ([("dev", ("dev",))], "special_file"),
    ([("a.txt", b"1"), ("a.txt", b"2")], "collision"),
    ([("a", b"file"), ("a/b.txt", b"x")], "collision"),
])
def test_unsafe_archives_are_rejected_and_leave_nothing_behind(tmp_path, members, reason):
    arc = tmp_path / "x.tar.gz"
    arc.write_bytes(build_tar(members))
    dest = tmp_path / "out"
    with pytest.raises(snapshot.SnapshotRejected) as err:
        snapshot.unpack(str(arc), str(dest))
    assert err.value.reason == reason
    assert not dest.exists()
    assert not (tmp_path / "escape.txt").exists() and not os.path.exists("/etc/evil")


LINKY = GOOD + [("src/alias.py", ("link", "app.py")), ("etc-link", ("link", "/etc/passwd")), ("up", ("link", "../../outside")),
                ("src/hard", ("hard", "src/app.py"))]


def test_links_are_skipped_not_written_and_counted(tmp_path):
    arc = tmp_path / "x.tar.gz"
    arc.write_bytes(build_tar(LINKY))
    stats = snapshot.unpack(str(arc), str(tmp_path / "out"))
    assert stats["links_skipped"] == 4 and sorted(stats["links"]) == ["etc-link", "src/alias.py", "src/hard", "up"]
    for root, dirs, files in os.walk(tmp_path / "out"):
        for name in dirs + files:
            assert not os.path.islink(os.path.join(root, name))
    assert not (tmp_path / "out" / "etc-link").exists() and not (tmp_path / "out" / "src" / "alias.py").exists()


def test_a_snapshot_with_links_answers_and_says_how_many_were_skipped(tmp_path, monkeypatch):
    status, out = call("tree", {"path": "src"}, data=build_tar(LINKY))
    assert status == 200 and out["links_skipped"] == 4
    kinds = {e["path"]: e for e in out["entries"]}
    assert kinds["src/alias.py"] == {"path": "src/alias.py", "name": "alias.py", "type": "link"}  # no target
    assert kinds["src/hard"]["type"] == "link" and kinds["src/app.py"]["type"] == "file"
    status, out = call("get", {"path": "README.md"}, data=build_tar(LINKY))
    assert status == 200 and out["links_skipped"] == 4
    monkeypatch.setattr(lf, "_cache", snapshot.WarmCache(str(tmp_path / "other")))
    status, out = call("get", {"path": "README.md"})  # a snapshot with no links: the field is absent
    assert "links_skipped" not in out


def test_get_and_tree_on_a_link_are_refused_and_search_never_follows_one():
    for action in ("get", "tree"):
        status, out = call(action, {"path": "etc-link"}, data=build_tar(LINKY))
        assert (status, out["error"]["code"]) == (422, "LINK_NOT_READABLE") and "followed" in out["error"]["message"]
    status, out = call("search", {"pattern": "root:"}, data=build_tar(LINKY))
    assert status == 200 and out["count"] == 0  # etc-link points at /etc/passwd and is never read


def test_oversized_archives_are_rejected(tmp_path):
    arc = tmp_path / "x.tar.gz"
    arc.write_bytes(build_tar([("a.txt", b"x" * 100), ("b.txt", b"y" * 100)]))
    with pytest.raises(snapshot.SnapshotRejected) as err:
        snapshot.unpack(str(arc), str(tmp_path / "o1"), max_unpacked=150)
    assert err.value.reason == "archive_too_large"
    with pytest.raises(snapshot.SnapshotRejected) as err:
        snapshot.unpack(str(arc), str(tmp_path / "o2"), max_file=50)
    assert err.value.reason == "file_too_large"
    with pytest.raises(snapshot.SnapshotRejected) as err:
        snapshot.unpack(str(arc), str(tmp_path / "o3"), max_members=2)
    assert err.value.reason == "too_many_members"


def test_a_compressed_tarball_over_the_bound_is_refused_before_it_is_stored(monkeypatch):
    monkeypatch.setattr(snapshot, "MAX_ARCHIVE_BYTES", 10)
    status, out = call("tree")
    assert (status, out["error"]["code"]) == (413, "SNAPSHOT_TOO_LARGE")


def test_a_rejected_snapshot_answers_422_and_names_the_reason_not_a_path_on_disk():
    status, out = call("tree", {}, data=build_tar([("/etc/x", b"x")]))
    assert status == 422 and out["error"]["code"] == "SNAPSHOT_REJECTED" and out["error"]["reason"] == "absolute_path"
    assert "/tmp" not in json.dumps(out)


def test_a_good_archive_unpacks_and_the_warm_copy_is_reused():
    s3 = FakeS3({KEY: build_tar(GOOD)})
    for _ in range(3):
        out = lf.handle(event("tree"), env=ENV, s3=s3)
        assert out["status"] == 200
    assert s3.gets == 1


def test_warm_cache_keeps_at_most_two_commits(tmp_path):
    cache = snapshot.WarmCache(str(tmp_path / "w"), keep=2)
    data = build_tar([("f.txt", b"x")])

    def fetch(dest):
        pathlib.Path(dest).write_bytes(data)
        return len(data)

    for i in range(4):
        cache.ensure(f"key-{i}", fetch)
        time.sleep(0.01)
    assert len([p for p in (tmp_path / "w").iterdir() if p.is_dir()]) <= 2


# ---------------------------------------------------------------------------- credentials and the handler's front door


def test_search_subprocess_starts_with_an_empty_environment(monkeypatch, tmp_path):
    seen = {}
    real = lf.subprocess.Popen

    def spy(cmd, **kw):
        seen.update(kw["env"])
        return real(cmd, **kw)

    monkeypatch.setattr(lf.subprocess, "Popen", spy)
    monkeypatch.setenv("COORDINATION_INTERNAL_API_KEY", "synthetic-service-key")
    root = tmp_path / "r"
    root.mkdir()
    (root / "a.txt").write_text("hit\n")
    out = lf.run_search(str(root), reads.validate_search({"pattern": "hit"}), 5)
    assert out["count"] == 1 and out["timed_out"] is False
    assert set(seen) <= {"PATH", "LANG", "PYTHONDONTWRITEBYTECODE", "PYTHONIOENCODING"}
    assert "synthetic-service-key" not in json.dumps(seen)


def test_the_entry_point_answers_a_direct_invoke(monkeypatch):
    for k, v in ENV.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(lf, "_s3", FakeS3({KEY: build_tar(GOOD)}))
    out = lf.lambda_handler(event("get", {"path": "README.md"}), None)
    assert out["status"] == 200 and out["text"].startswith("# example")


def test_plane_must_match_prefix_and_name_must_be_known():
    for env in (dict(ENV, S3_ENV_PREFIX=""),
                dict(ENV, AWS_LAMBDA_FUNCTION_NAME="enceladus-code-read", S3_ENV_PREFIX="gamma/"),
                dict(ENV, AWS_LAMBDA_FUNCTION_NAME="something-else")):
        status, out = call("tree", {}, env=env)
        assert status == 500 and out["error"]["code"] in ("PLANE_PREFIX_MISMATCH", "PLANE_UNKNOWN")
    assert lf.plane_prefix(dict(ENV, AWS_LAMBDA_FUNCTION_NAME="enceladus-code-read", S3_ENV_PREFIX="")) == ""
    assert lf.snapshot_key("", REPO, COMMIT) == f"code-snapshots/{REPO}/{COMMIT}.tar.gz"


def test_the_module_reaches_no_network_no_key_and_no_other_service():
    text = (HERE / "lambda_function.py").read_text()
    code = text.split('"""', 2)[2]
    for forbidden in ("urllib", "http.client", "requests", "dynamodb", "boto3.client(\"lambda\"", "COORDINATION_INTERNAL", "secretsmanager"):
        assert forbidden not in code, forbidden
